/* LegacyTail privileged controller. A socket request never becomes a
 * shell command or child argument. Run the actual network client unmodified
 * as a supervised child and expose only bounded, non-secret observations. */
#define _DEFAULT_SOURCE 1
#define _GNU_SOURCE 1
#include "service.h"
#include "peer_report.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach_time.h>
#else
#include <time.h>
#endif

#ifdef LT_TEST_BUILD
#define OWNER_UID (geteuid())
#else
#define OWNER_UID ((uid_t)0)
#endif
#define MAX_PEERS 256
#define LINE_CAP 512
#define JSON_CAP 98304
static volatile sig_atomic_t dying;
static pid_t child = -1;
static int logs = -1, listener = -1, lockfd = -1;
static int desired, ready, autostart, insecure, backoff = 1;
static int stopping, auth_required;
static unsigned long long next_start, stop_deadline, since_ready;
static char address[64], line[LINE_CAP];
static const char *state = "stopped", *message = "Stopped";
static size_t used;
static int overflow;
static uid_t mobile_uid;
static gid_t mobile_gid;
static int query_fd=-1,report_fd=-1;
static unsigned long long probe_deadline,next_probe;
static uint32_t serial;
static char ping_ip[16],ping_result[64];
struct peer { LTReport meta;char address[INET_ADDRSTRLEN]; const char *route; };
static struct peer peers[MAX_PEERS];
static unsigned peer_count;

static void on_signal(int sig) { (void)sig; dying=1; }
static unsigned long long now_ms(void) {
#ifdef __APPLE__
    static mach_timebase_info_data_t scale;
    if(!scale.denom)mach_timebase_info(&scale);
    if(scale.denom){
        double ns=(double)mach_absolute_time()*scale.numer/scale.denom;
        return (unsigned long long)(ns/1000000.0);
    }
#else
    struct timespec tv;
    if(!clock_gettime(CLOCK_MONOTONIC,&tv))return (unsigned long long)tv.tv_sec*1000+tv.tv_nsec/1000000;
#endif
    struct timeval fallback;gettimeofday(&fallback,NULL);
    return (unsigned long long)fallback.tv_sec*1000+fallback.tv_usec/1000;
}
static int nonblock(int fd) {
    return fcntl(fd,F_SETFL,O_NONBLOCK) || fcntl(fd,F_SETFD,FD_CLOEXEC);
}
static int protected_file(int fd, off_t size) {
    struct stat st;
    return !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==OWNER_UID &&
        !(st.st_mode&077) && st.st_nlink==1 && (size<0 || size==st.st_size);
}
static int identity_ok(void) {
    int fd=open(LT_IDENTITY,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return 0;
    int ok=protected_file(fd,64);
    close(fd);return ok;
}
static int marker(const char *path) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return 0;
    int ok=protected_file(fd,0);close(fd);return ok;
}
static int set_marker(const char *path,int enabled) {
    if(!enabled)return !unlink(path)||errno==ENOENT ? 0 : -1;
    if(marker(path))return 0;
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0)return -1;
    int rc=fsync(fd);close(fd);
    if(rc)unlink(path);
    return rc;
}
static void clear_observations(void) {
    probe_deadline=0;ping_ip[0]=ping_result[0]=0;memset(peers,0,sizeof peers);
    ready=0;address[0]=0;peer_count=0;since_ready=0;
}
static void note_peer(const char *p,const char *route) {
    char ip[INET_ADDRSTRLEN];struct in_addr a;
    size_t n=strspn(p,"0123456789.");
    if(!n||n>=sizeof(ip))return;
    memcpy(ip,p,n);ip[n]=0;
    if(inet_pton(AF_INET,ip,&a)!=1)return;
    if(ntohl(a.s_addr)>>22 != 0x191)return; /* 100.64.0.0/10 */
    for(unsigned i=0;i<peer_count;i++)if(!strcmp(peers[i].address,ip)){
        if(route)peers[i].route=route;
        return;
    }
    if(peer_count<MAX_PEERS){strcpy(peers[peer_count].address,ip);peers[peer_count].route=route;peer_count++;}
}
static int begins(const char *s,const char *prefix){return !strncmp(s,prefix,strlen(prefix));}
// Only compile-time event labels enter the ring. No child output or addresses.
#define HISTORY 80
static struct { long ts; const char *label; } history[HISTORY];
static unsigned cursor,filled;
static void event(const char *label) {
    history[cursor].ts=(long)time(NULL);
    history[cursor].label=label;
    cursor=(cursor+1)%HISTORY;
    if(filled<HISTORY)filled++;
}
static void observe(const char *s) {
    static const char assigned[]="Assigned node address: ";
    if(begins(s,"Connecting to DERP "))event("正在连接 DERP");
    else if(begins(s,"DERP verified TLS:"))event("DERP TLS 验证成功");
    else if(begins(s,"DERP UNVERIFIED test TLS:"))event("该中继未验证证书");
    else if(begins(s,"DERP TLS certificate verification failed"))event("DERP 证书验证失败");
    else if(begins(s,"DERP TLS handshake"))event("DERP TLS 握手失败");
    else if(begins(s,"DERP HTTP Upgrade not accepted"))event("DERP 协议升级失败");
    else if(begins(s,"DERP ServerInfo authentication failed"))event("DERP 服务器认证失败");
    else if(begins(s,assigned)){
        event("已收到设备地址");
        struct in_addr a;char ip[INET_ADDRSTRLEN];
        size_t n=strspn(s+sizeof(assigned)-1,"0123456789.");
        if(n && n<sizeof(ip)){
            memcpy(ip,s+sizeof(assigned)-1,n);ip[n]=0;
            if(inet_pton(AF_INET,ip,&a)==1 && ntohl(a.s_addr)>>22==0x191)
                snprintf(address,sizeof(address),"%s/32",ip);
        }
    }else if(begins(s,"MESH READY:") && desired && !stopping){
        event("隧道和中继已就绪");ready=1;since_ready=now_ms();state="connected";message="Tunnel and relay ready";
    }else if(begins(s,"Mesh down:") || begins(s,"Control map changed/disconnected;") ||
        begins(s,"Home DERP disconnected;") || begins(s,"Reconnecting to coordinator")){
        clear_observations();
        event("网络发生变化");if(desired&&!stopping){state="retrying";message="Refreshing tunnel";}
    }else if(begins(s,"Login URL")){
        event("设备需要登录授权");auth_required=1;message="Identity needs authorization using the root registration CLI";
    }else if(begins(s,"Peer route installed: ")){
        note_peer(s+strlen("Peer route installed: "),NULL);
    }else if(begins(s,"WireGuard session ready: ")){
        event("WireGuard 会话已建立");note_peer(s+strlen("WireGuard session ready: "),NULL);
    }else if(begins(s,"Inbound WireGuard handshake accepted: ")){
        event("收到 WireGuard 握手");note_peer(s+strlen("Inbound WireGuard handshake accepted: "),NULL);
    }else if(begins(s,"DISCO ping replied: ")){
        if(strstr(s," via DERP "))note_peer(s+strlen("DISCO ping replied: "),"DERP");
    }
}
static void read_logs(void) {
    char buf[2048];ssize_t n;
    if(logs<0)return;
    /* Bound work per iteration even if client keeps writing continuously. */
    for(int r=0;r<32;r++){
        n=read(logs,buf,sizeof(buf));
        if(n<0){if(errno==EINTR)continue;break;}
        if(!n){close(logs);logs=-1;break;}
        for(ssize_t i=0;i<n;i++){
            char c=buf[i];
            if(c=='\n'){if(!overflow){line[used]=0;observe(line);}used=0;overflow=0;}
            else if(used<sizeof(line)-1 && !overflow)line[used++]=c;
            else overflow=1;
        }
    }
}
static void read_reports(void){
    LTReport r;
    while(report_fd>=0 && read(report_fd,&r,sizeof r)==sizeof r){
        if(r.token){
            if(r.token==serial && probe_deadline && now_ms()<probe_deadline){
                probe_deadline=0;
                if(r.result==1||r.result==2)
                    snprintf(ping_result,sizeof ping_result,"%u ms · %s",r.ms,r.result==1?"直连 UDP":"DERP");
                else strcpy(ping_result,"发送失败");
            }
            continue;
        }
        char ip[16];
        if(!inet_ntop(AF_INET,r.ip,ip,sizeof ip))continue;
        note_peer(ip,NULL);
        for(unsigned i=0;i<peer_count;i++)if(!strcmp(peers[i].address,ip)){
            r.host[63]=r.owner[63]=0;
            for(int k=0;k<2;k++)for(char *s=k?r.host:r.owner;*s;s++)
                if((unsigned char)*s<32||*s=='"'||*s=='\\')*s=' ';
            peers[i].meta=r;break;
        }
    }
    if(probe_deadline && now_ms()>=probe_deadline){probe_deadline=0;strcpy(ping_result,"请求超时");}
}
static const char *queue_ping(const char *ip){
    if(!ready || stopping || query_fd<0)return "请先连接";
    if(probe_deadline || now_ms()<next_probe)return "请稍后重试";
    for(unsigned i=0;i<peer_count;i++){
        if(strcmp(peers[i].address,ip)||!peers[i].meta.can_ping)continue;
        LTProbe q={0};
        if(!++serial)serial++;
        q.token=serial;memcpy(q.ip,peers[i].meta.ip,4);
        if(write(query_fd,&q,sizeof q)!=sizeof q)return "请求失败";
        next_probe=now_ms()+1000;probe_deadline=now_ms()+6500;
        strcpy(ping_ip,ip);ping_result[0]=0;return NULL;
    }
    return "没有可用的节点路由";
}
static void close_reports(void){
    if(query_fd>=0)close(query_fd);
    if(report_fd>=0)close(report_fd);
    query_fd=report_fd=-1;
}
static int start_child(void) {
    int p[2];clear_observations();auth_required=0;used=0;overflow=0;
    if(!identity_ok()){desired=0;state="error";message="Register or migrate the root identity first";return -1;}
    if(pipe(p)){state="retrying";message="Could not create child pipe";return -1;}
    if(nonblock(p[0])){close(p[0]);close(p[1]);state="retrying";message="Could not configure child pipe";return -1;}
    int q[2]={-1,-1},r[2]={-1,-1};
    if(pipe(q)||pipe(r)||nonblock(q[0])||nonblock(q[1])||nonblock(r[0])){
        for(int i=0;i<2;i++){close(p[i]);if(q[i]>=0)close(q[i]);if(r[i]>=0)close(r[i]);}
        state="retrying";message="Peer channel unavailable";return -1;
    }
    child=fork();
    if(child==0){
        char *const argv[]={(char*)LT_EXEC,"up",(char*)LT_IDENTITY,NULL};
        char *const env_normal[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","HOME=/var/root","LEGACYTAIL_REPORTS=1",NULL};
        char *const env_insecure[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","HOME=/var/root","LEGACYTAIL_REPORTS=1","LEGACYTAIL_ALLOW_INSECURE_DERP=1",NULL};
        close(p[0]);dup2(p[1],STDOUT_FILENO);dup2(p[1],STDERR_FILENO);
        if(p[1]>STDERR_FILENO)close(p[1]);
        close(listener);close(lockfd);
        close(q[1]);close(r[0]);
        if(dup2(q[0],0)<0)_exit(127);
        close(q[0]);
        if(dup2(r[1],3)<0)_exit(127);
        if(r[1]!=3)close(r[1]);
        execve(LT_EXEC,argv,insecure?env_insecure:env_normal);_exit(127);
    }
    close(q[0]);close(r[1]);report_fd=r[0];query_fd=q[1];
    close(p[1]);
    if(child<0){close_reports();close(p[0]);state="retrying";message="Could not start client";return -1;}
    event("正在启动隧道");logs=p[0];state="starting";message="Connecting";return 0;
}
static void stop_child(void) {
    event("收到断开请求");desired=0;ready=0;
    if(child>0 && !stopping){kill(child,SIGTERM);stopping=1;stop_deadline=now_ms()+8000;}
    state=child>0?"stopping":"stopped";
    message=child>0?"Stopping tunnel":"Stopped";
}
static void tick(void) {
    unsigned long long now=now_ms();
    read_logs();read_reports();
    if(child>0){
        int stat=0;pid_t r=waitpid(child,&stat,WNOHANG);
        if(r==child || (r<0 && errno==ECHILD)){
            read_logs();close_reports();if(logs>=0)close(logs);logs=-1;child=-1;stopping=0;
            if(since_ready && now-since_ready>=30000)backoff=1;
            clear_observations();
            if(auth_required){desired=0;state="error";message="Identity needs root CLI authorization";}
            else if(desired){event("进程退出，等待重连");state="retrying";message="Client exited; reconnecting";next_start=now+(unsigned)backoff*1000;
                if(backoff<60)backoff=backoff<30?backoff*2:60;}
            else{event("隧道已停止");state="stopped";message="Stopped";}
        }else if(stopping && now>=stop_deadline)kill(child,SIGKILL);
    }
    if(desired && child<0 && now>=next_start){
        if(start_child() && desired){next_start=now+(unsigned)backoff*1000;if(backoff<60)backoff=backoff<30?backoff*2:60;}
    }
}
static int principal(int fd, uid_t *uid) {
    gid_t gid;
#ifdef __APPLE__
    if(getpeereid(fd,uid,&gid))return -1;
#else
    struct ucred cred;socklen_t n=sizeof(cred);
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&n))return -1;
    *uid=cred.uid;gid=cred.gid;
#endif
    (void)gid;
    return *uid==OWNER_UID||*uid==mobile_uid?0:-1;
}
// Mobile may request a system prompt. Only the fixed root helper's explicit
// alternate-button result can approve a change. No URL enters the socket.
static pid_t prompt_pid=-1;
static int prompt_mode;
static unsigned long long next_prompt;
static const char *notice="";
static const char *request_prompt(int fd,int mode){
    if(prompt_pid>0 || now_ms()<next_prompt)return "Please wait";
    if((!mode || mode>=3) && (child>0 || desired || stopping))return "Disconnect first";
    if(mode==1 && !identity_ok())return "Sign in first";
    next_prompt=now_ms()+8000;
    pid_t p=fork();
    if(p<0)return "Cannot open confirmation";
    if(!p){
        close(fd);close(listener);close(lockfd);
        if(logs>=0)close(logs);
        int nullfd=open("/dev/null",O_RDWR);
        if(nullfd<0)_exit(1);
        for(int i=0;i<3;i++)if(dup2(nullfd,i)<0)_exit(1);
        if(nullfd>2)close(nullfd);
        char *args[]={"/usr/bin/legacytail-approval",mode==0?"login":mode==1?"on":mode==2?"off":mode==3?"strict":"test",NULL};
        char *env[]={"PATH=/usr/bin:/bin","HOME=/var/root",NULL};
        alarm(280);
        execve(args[0],args,env);_exit(1);
    }
    event("等待系统确认");prompt_pid=p;prompt_mode=mode;notice="请按系统提示确认，若未出现弹窗请稍后重试";
    return NULL;
}
static void reap_prompt(void){
    if(prompt_pid<=0)return;
    int status=0;
    pid_t p=waitpid(prompt_pid,&status,WNOHANG);
    if(p<=0)return;
    prompt_pid=-1;
    int rc=WIFEXITED(status)?WEXITSTATUS(status):1;
    if(rc)event(rc==2?"系统确认已取消":rc==3?"等待连接验证授权":"系统操作失败");
    if(rc==2)notice="已取消或系统确认不可用";
    else if(rc==3)notice="请打开连接开关以验证授权";
    else if(rc)notice="操作失败，请检查网络和系统时间后重试";
    else if(prompt_mode>=3){
        if(child>0 || desired || stopping)notice="请断开连接后再修改";
        else if(set_marker(LT_INSECURE,prompt_mode==4))notice="无法保存 TLS 设置";
        else {
            insecure=prompt_mode==4;
            notice=insecure?"已关闭强制验证，仅控制端指定的中继可跳过验证":"已恢复 DERP TLS 强制验证";
        }
        event(notice);
    }
    else if(!prompt_mode)notice="已授权，请打开连接开关";
    else if(set_marker(LT_AUTOSTART,prompt_mode==1))notice="无法保存开机设置";
    else {autostart=prompt_mode==1;notice="";event(autostart?"已开启开机连接":"已关闭开机连接");}
}

static int json_status(char *out,size_t cap,int ok,int include_peers,const char *err) {
    /* Strings inserted below are fixed literals or validated IPv4 addresses;
       no control-server log text, key data or authorization URLs are exposed. */
    int n=snprintf(out,cap,"{\"ok\":%s,\"state\":\"%s\",\"pid\":%ld,\"address\":\"%s\",\"message\":\"%s\",\"autostart\":%s,\"insecureDerp\":%s",
        ok?"true":"false",state,(long)(child>0?child:0),include_peers==2?"":address,err?err:message,
        autostart?"true":"false",insecure?"true":"false");
    if(n<0||(size_t)n>=cap)return -1;
    n+=snprintf(out+n,cap-n,",\"pending\":%s,\"identity\":%s,\"notice\":\"%s\"",prompt_pid>0?"true":"false",identity_ok()?"true":"false",notice);
    if(n<0||(size_t)n>=cap)return -1;
    if(include_peers==2){
        n+=snprintf(out+n,cap-n,",\"events\":[");
        for(unsigned i=0;i<filled;i++){
            unsigned j=(cursor+HISTORY-1-i)%HISTORY;
            if((size_t)n>=cap)return -1;
            n+=snprintf(out+n,cap-n,"%s[%ld,\"%s\"]",i?",":"",history[j].ts,history[j].label);
        }
        if((size_t)n>=cap)return -1;
        n+=snprintf(out+n,cap-n,"]");
    }else if(include_peers){
        n+=snprintf(out+n,cap-n,",\"peers\":[");
        for(unsigned i=0;i<peer_count;i++){
            const LTReport *r=&peers[i].meta;
            if((size_t)n>=cap)return -1;
            n+=snprintf(out+n,cap-n,"%s{\"address\":\"%s\",\"name\":\"%s\",\"owner\":\"%s\",\"online\":%s,\"canPing\":%s%s%s%s}",
                i?",":"",peers[i].address,r->host,r->owner,r->online==1?"true":r->online==2?"false":"null",
                r->can_ping?"true":"false",peers[i].route?",\"route\":\"":"",peers[i].route?peers[i].route:"",peers[i].route?"\"":"");
        }
        if((size_t)n>=cap)return -1;
        n+=snprintf(out+n,cap-n,"]");
    }
    if(include_peers!=2 && ping_ip[0] && (size_t)n<cap)
        n+=snprintf(out+n,cap-n,",\"pingIP\":\"%s\",\"pingID\":%u,\"pingResult\":\"%s\"",ping_ip,serial,ping_result);
    if((size_t)n+3>cap)return -1;
    memcpy(out+n,"}\n",3);return n+2;
}
static int recv_command(int fd,char *b,size_t cap) {
    size_t n=0;unsigned long long end=now_ms()+500;
    while(n<cap-1){
        int ms=(int)(end-now_ms());if(ms<=0)return -1;
        struct pollfd p={fd,POLLIN,0};
        if(poll(&p,1,ms)<=0)return -1;
        ssize_t r=read(fd,b+n,cap-1-n);
        if(r<=0)return -1;
        for(ssize_t i=0;i<r;i++){
            char c=b[n+i];if(c=='\n'){if((size_t)i!=(size_t)r-1)return -1;b[n+i]=0;return 0;}
            if(c<' '||c>'~')return -1;
        }
        n+=(size_t)r;
    }
    return -1;
}
static void write_reply(int fd,const char *b,size_t n) {
    unsigned long long end=now_ms()+500;
    while(n){
        int ms=(int)(end-now_ms());if(ms<=0)break;
        struct pollfd p={fd,POLLOUT,0};if(poll(&p,1,ms)<=0)break;
        ssize_t r=write(fd,b,n);if(r<=0)break;b+=r;n-=(size_t)r;
    }
}
static void client(int fd) {
    uid_t uid;char cmd[64],res[JSON_CAP];int ok=1,include=0;const char *err=NULL;
    if(nonblock(fd) || principal(fd,&uid))return;
    if(recv_command(fd,cmd,sizeof(cmd))){ok=0;err="Invalid command";}
    else if(!strcmp(cmd,"STATUS")){}
    else if(!strcmp(cmd,"PEERS")){include=1;}
    else if(begins(cmd,"PING ")){err=queue_ping(cmd+5);ok=err==NULL;}
    else if(!strcmp(cmd,"LOGS")){include=2;}
    else if(!strcmp(cmd,"TLS STRICT") || !strcmp(cmd,"TLS TEST")){
        err=request_prompt(fd,!strcmp(cmd,"TLS STRICT")?3:4);
        ok=err==NULL;
    }
    else if(!strcmp(cmd,"LOGIN") || !strcmp(cmd,"ASK ON") || !strcmp(cmd,"ASK OFF")){
        err=request_prompt(fd,!strcmp(cmd,"LOGIN")?0:!strcmp(cmd,"ASK ON")?1:2);
        ok=err==NULL;
    }
    else if(!strcmp(cmd,"START") && prompt_pid>0 && (!prompt_mode || prompt_mode>=3)){ok=0;err="等待系统确认";}
    else if(!strcmp(cmd,"START")){
        notice="";
        if(stopping){ok=0;err="Wait for stop to finish";}
        else if(!identity_ok()){ok=0;err="Register or migrate the root identity first";}
        else if(!desired){desired=1;backoff=1;next_start=0;tick();if(!desired){ok=0;err=message;}}
    }else if(!strcmp(cmd,"STOP"))stop_child();
    else if(uid==OWNER_UID && (!strcmp(cmd,"AUTOSTART ON")||!strcmp(cmd,"AUTOSTART OFF"))){
        int v=!strcmp(cmd,"AUTOSTART ON");
        if(set_marker(LT_AUTOSTART,v)){ok=0;err="Cannot update autostart";}else autostart=v;
    }else if(uid==OWNER_UID && (!strcmp(cmd,"INSECURE ON")||!strcmp(cmd,"INSECURE OFF"))){
        int v=!strcmp(cmd,"INSECURE ON");
        if(child>0||desired){ok=0;err="Stop the tunnel before changing TLS test opt-in";}
        else if(set_marker(LT_INSECURE,v)){ok=0;err="Cannot update TLS test opt-in";}else insecure=v;
    }else{ok=0;err="Unsupported or unauthorized command";}
    int n=json_status(res,sizeof(res),ok,include,err);
    if(n>0)write_reply(fd,res,(size_t)n);
}
static const char *startup_step="检查目录";
static void record_startup(const char *step,int code) {
#if defined(__APPLE__) && !defined(LT_TEST_BUILD)
    const char *path="/Library/LegacyTail/startup";
    int fd=open(path,O_WRONLY|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0)return;
    struct stat st;
    if(!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==0 && st.st_nlink==1 &&
       !(st.st_mode&022) && !ftruncate(fd,0)){
        char buf[96];int n=snprintf(buf,sizeof buf,"%s (%d)",step,code);
        if(n>0 && n<(int)sizeof buf && write(fd,buf,n)==n)fchmod(fd,0644);
    }
    close(fd);
#else
    (void)step;(void)code;
#endif
}
static int socket_setup(void) {
    struct sockaddr_un sa;struct stat st;
    char parent[sizeof(sa.sun_path)];strcpy(parent,LT_SOCKET);
    char *slash=strrchr(parent,'/');if(!slash)return -1;*slash=0;
    if(lstat(parent,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=OWNER_UID||(st.st_mode&022))return -1;
    startup_step="获取服务锁";errno=0;
    lockfd=open(LT_LOCK,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK,0600);
    if(lockfd<0||!protected_file(lockfd,0)||flock(lockfd,LOCK_EX|LOCK_NB))return -1;
    startup_step="清理旧连接";errno=0;
    if(!lstat(LT_SOCKET,&st)){
        if(st.st_uid!=OWNER_UID||!S_ISSOCK(st.st_mode)||unlink(LT_SOCKET))return -1;
    }else if(errno!=ENOENT)return -1;
    startup_step="创建套接字";errno=0;
    listener=socket(AF_UNIX,SOCK_STREAM,0);
    if(listener<0)return -1;
    memset(&sa,0,sizeof(sa));sa.sun_family=AF_UNIX;
#ifdef __APPLE__
    sa.sun_len=sizeof(sa);
#endif
    if(strlen(LT_SOCKET)>=sizeof(sa.sun_path))return -1;
    strcpy(sa.sun_path,LT_SOCKET);
    startup_step="绑定路径";errno=0;
    if(bind(listener,(struct sockaddr*)&sa,sizeof(sa)))return -1;
    startup_step="设置访问权限";errno=0;
    if(chown(LT_SOCKET,OWNER_UID,mobile_gid)||chmod(LT_SOCKET,0660)||listen(listener,8)||nonblock(listener)){
        unlink(LT_SOCKET);return -1;
    }
    return 0;
}
int main(void) {
    if(geteuid()!=OWNER_UID){fprintf(stderr,"legacytaild requires root\n");return 1;}
#ifdef LT_TEST_BUILD
    mobile_uid=geteuid();mobile_gid=getegid();
#else
    struct passwd *pw=getpwnam("mobile");
    if(!pw){record_startup("查找 mobile 用户",errno);fprintf(stderr,"mobile user unavailable\n");return 1;}
    mobile_uid=pw->pw_uid;mobile_gid=pw->pw_gid;
#endif
    umask(077);signal(SIGPIPE,SIG_IGN);signal(SIGTERM,on_signal);signal(SIGINT,on_signal);
    if(socket_setup()){record_startup(startup_step,errno);perror("Cannot create secure control socket");return 1;}
    event("后台服务已启动");record_startup("服务已监听",0);
    autostart=marker(LT_AUTOSTART);insecure=marker(LT_INSECURE);desired=autostart;
    while(!dying){
        reap_prompt();tick();
        struct pollfd f={listener,POLLIN,0};
        if(poll(&f,1,200)>0&&(f.revents&POLLIN)){
            int fd=accept(listener,NULL,NULL);if(fd>=0){client(fd);close(fd);}
        }
    }
    if(prompt_pid>0)kill(prompt_pid,SIGTERM);
    stop_child();
    while(child>0){tick();usleep(50000);}
    close(listener);unlink(LT_SOCKET);close(lockfd);return 0;
}
