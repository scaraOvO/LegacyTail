/* LegacyTail: experimental Tailscale control-plane port. No data plane yet. */
#define _POSIX_C_SOURCE 200809L
#include "microlink_internal.h"
#include "esp_random.h"
#include "x25519.h"
#include "crypto.h"
#include "cJSON.h"
#include "legacy_ping.h"
#include "legacy_mesh.h"
#include "legacy_dns.h"
#include <arpa/inet.h>
#include "legacy_disco.h"
#include <sys/select.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define CAP (2u*1024u*1024u)
#define FRAME_MAX 4096u
#define PROTO 131
#define HOST "controlplane.tailscale.com"
#define PIN "7d2792f9c98d753d2042471536801949104c247f95eac770f8fb321595e2173b"
int probe_utun(void);
static int io_all(int fd, void *v, size_t n, int wr) {
    unsigned char *p=v;
    while(n){ssize_t k=wr?write(fd,p,n):read(fd,p,n);if(k<0&&errno==EINTR)continue;
        if(k<=0)return -1;p+=k;n-=(size_t)k;}
    return 0;
}
void esp_fill_random(void *p,size_t n){
    int fd=open("/dev/urandom",O_RDONLY);
    if(fd<0||io_all(fd,p,n,0)){perror("secure random");exit(1);}
    close(fd);
}
static uint32_t be32(const uint8_t *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static int unhex(const char *s,uint8_t out[32]){
    if(strlen(s)!=64)return -1;
    for(int i=0;i<32;i++){char b[3]={s[2*i],s[2*i+1],0};if(!isxdigit((unsigned char)b[0])||!isxdigit((unsigned char)b[1]))return -1;
        out[i]=(uint8_t)strtoul(b,NULL,16);}
    return 0;
}
static void hex(const uint8_t *p,char *out){static const char d[]="0123456789abcdef";for(int i=0;i<32;i++){out[i*2]=d[p[i]>>4];out[i*2+1]=d[p[i]&15];}out[64]=0;}
static void b64(const uint8_t *p,size_t n,char *out){
    static const char a[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    while(n){unsigned v=(unsigned)p[0]<<16;if(n>1)v|=(unsigned)p[1]<<8;if(n>2)v|=p[2];
        *out++=a[v>>18];*out++=a[(v>>12)&63];*out++=n>1?a[(v>>6)&63]:'=';*out++=n>2?a[v&63]:'=';
        if(n<=3)break;p+=3;n-=3;}*out=0;
}
static int dial(const char *host,const char *port){
    struct addrinfo hints={0},*head=NULL,*p;hints.ai_socktype=SOCK_STREAM;hints.ai_family=AF_UNSPEC;
    int r=getaddrinfo(host,port,&hints,&head);if(r){fprintf(stderr,"DNS: %s\n",gai_strerror(r));return -1;}
    int fd=-1;struct timeval tv={15,0};
    for(p=head;p;p=p->ai_next){fd=socket(p->ai_family,p->ai_socktype,p->ai_protocol);if(fd<0)continue;
        setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
        if(!connect(fd,p->ai_addr,p->ai_addrlen))break;close(fd);fd=-1;}
    freeaddrinfo(head);if(fd<0)perror("connect");return fd;
}
/* Write new state only when explicitly registering; reject symlinks and unsafe permissions. */
static int identity(const char *path,uint8_t keys[64]){
    int fd=open(path,O_RDONLY|O_NOFOLLOW);
    if(fd>=0){struct stat st;int ok=fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&!(st.st_mode&077)&&st.st_size==64;
        int rc=ok?io_all(fd,keys,64,0):-1;close(fd);if(rc)fprintf(stderr,"Unsafe or invalid identity file.\n");return rc;}
    if(errno!=ENOENT){perror("identity");return -1;}
    esp_fill_random(keys,64);fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0){perror("create identity");return -1;}int rc=io_all(fd,keys,64,1);if(!rc)rc=fsync(fd);
    close(fd);if(rc)fprintf(stderr,"Identity write failed; inspect file.\n");return rc;
}
typedef struct{int fd;ml_noise_state_t ns;uint8_t buf[CAP];size_t size;uint8_t *updates;size_t updates_len;int updates_closed;} Conn;
static int record_send(Conn *c,const uint8_t *p,size_t n){
    while(n){size_t k=n>FRAME_MAX-16?FRAME_MAX-16:n;uint16_t l=k+16;uint8_t b[FRAME_MAX+3];
        if(c->ns.tx_nonce==UINT64_MAX)return -1;
        b[0]=4;b[1]=l>>8;b[2]=l;
        if(ml_noise_encrypt(c->ns.tx_key,c->ns.tx_nonce++,NULL,0,p,k,b+3)||io_all(c->fd,b,l+3,1))return -1;
        p+=k;n-=k;}return 0;
}
static int record_recv(Conn *c){
    uint8_t h[3],b[65535];if(io_all(c->fd,h,3,0))return -1;
    size_t n=((size_t)h[1]<<8)|h[2];
    if(h[0]!=4||n<16||n-16>CAP-c->size||c->ns.rx_nonce==UINT64_MAX)return -1;
    if(io_all(c->fd,b,n,0)||ml_noise_decrypt(c->ns.rx_key,c->ns.rx_nonce,NULL,0,b,n,c->buf+c->size))return -1;
    c->ns.rx_nonce++;c->size+=n-16;return 0;
}
static int ensure(Conn *c,size_t n){while(c->size<n)if(record_recv(c))return -1;return 0;}
static void consume(Conn *c,size_t n){memmove(c->buf,c->buf+n,c->size-n);c->size-=n;}
static int handshake(Conn *c,const char *host,const uint8_t *pin,const uint8_t *key){
    uint8_t pub[32],m[128];size_t n;char b[200],request[512],response[8192];
    x25519_base(pub,key,1);ml_noise_init(&c->ns,key,pub,pin);
    if(ml_noise_write_msg1(&c->ns,m,&n)||n!=101)return -1;
    b64(m,n,b);int k=snprintf(request,sizeof(request),"POST /ts2021 HTTP/1.1\r\nHost: %s\r\nUpgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\nX-Tailscale-Handshake: %s\r\nContent-Length: 0\r\n\r\n",host,b);
    if(k<0||(size_t)k>=sizeof(request)||io_all(c->fd,request,k,1))return -1;
    size_t i=0;for(;i<sizeof(response)-1;i++){if(io_all(c->fd,response+i,1,0))return -1;
        if(i>=3&&!memcmp(response+i-3,"\r\n\r\n",4))break;}
    if(i==sizeof(response)-1)return -1;response[i+1]=0;
    if(strncmp(response,"HTTP/1.1 101 ",13)){fprintf(stderr,"Upgrade rejected: %.80s\n",response);return -1;}
    uint8_t h[3];if(io_all(c->fd,h,3,0)||h[0]!=2||h[1]!=0||h[2]!=48||io_all(c->fd,m,48,0)||ml_noise_read_msg2(&c->ns,m,48))return -1;
    puts("Noise IK authenticated the pinned coordination server.");return 0;
}
static int early(Conn *c,uint8_t challenge[32],int *has){
    *has=0;if(ensure(c,5))return -1;
    if(memcmp(c->buf,"\xff\xff\xffTS",5))return 0;
    if(ensure(c,9))return -1;uint32_t n=be32(c->buf+5);if(n>CAP-9||ensure(c,9+n))return -1;
    char *buf=malloc(n+1);if(!buf)return -1;memcpy(buf,c->buf+9,n);buf[n]=0;
    cJSON *j=cJSON_Parse(buf);free(buf);if(!j)return -1;
    const cJSON *item=cJSON_GetObjectItemCaseSensitive(j,"nodeKeyChallenge");
    const char *s=cJSON_GetStringValue(item);
    if(s){if(strncmp(s,"chalpub:",8)||unhex(s+8,challenge)){cJSON_Delete(j);return -1;}*has=1;}
    cJSON_Delete(j);consume(c,9+n);return 0;
}
/* Receive HTTP/2 SETTINGS and optional EARLY noise challenge before requests. */
static int h2_settings(Conn *c,uint8_t challenge[32],int *has){
    uint8_t p[80];int n=ml_h2_build_preface(p,sizeof(p));
    if(n<0||record_send(c,p,n)||early(c,challenge,has))return -1;
    if(ensure(c,9))return -1;
    unsigned len=((unsigned)c->buf[0]<<16)|((unsigned)c->buf[1]<<8)|c->buf[2];
    if(c->buf[3]!=4||c->buf[4]&1||be32(c->buf+5)!=0||len%6||len>CAP-9||ensure(c,9+len))return -1;
    consume(c,9+len);n=ml_h2_build_settings_ack(p,sizeof(p));
    if(n<0||record_send(c,p,n))return -1;
    printf("Encrypted HTTP/2 SETTINGS verified; EarlyNoise challenge: %s.\n",*has?"yes":"absent");return 0;
}
/* Check length-prefixed map frames incrementally; return as soon as our node
   is present, even while a streaming HTTP response stays open. */
static uint32_t le32(const uint8_t *b){return (uint32_t)b[0]|((uint32_t)b[1]<<8)|((uint32_t)b[2]<<16)|((uint32_t)b[3]<<24);}
static int map_has_node(const char *out,size_t total){
    size_t pos=0;
    while(total-pos>=4){
        uint32_t n=le32((const uint8_t*)out+pos);
        if(!n||n>CAP-4)return -1;
        if(n>total-pos-4)return 0;
        cJSON *j=cJSON_ParseWithLength(out+pos+4,n);
        if(!j)return -1;
        cJSON *a=cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(j,"Node"),"Addresses");
        int ok=cJSON_IsArray(a)&&cJSON_GetArraySize(a)>0;
        cJSON_Delete(j);if(ok)return 1;pos+=4+n;
    }
    return 0;
}
static void hostinfo(cJSON *root){
    cJSON *info=cJSON_AddObjectToObject(root,"Hostinfo");
    cJSON_AddStringToObject(info,"Hostname","legacytail-experimental");
    cJSON_AddStringToObject(info,"OS","iOS");cJSON_AddStringToObject(info,"OSVersion","6.0");
    cJSON_AddStringToObject(info,"GoArch","arm");
}
static int updates_append(Conn*c,const uint8_t *p,size_t n){
    if(n>CAP-c->updates_len)return -1;
    if(!c->updates){c->updates=malloc(CAP);if(!c->updates)return -1;}
    memcpy(c->updates+c->updates_len,p,n);c->updates_len+=n;return 0;
}
static int flow_credit(Conn*c,uint32_t sid,size_t len){
    if(!len)return 0;uint8_t wu[13];
    int n=ml_h2_build_window_update(wu,sizeof(wu),0,(uint32_t)len);
    if(n<0||record_send(c,wu,n))return -1;
    n=ml_h2_build_window_update(wu,sizeof(wu),sid,(uint32_t)len);
    return n<0||record_send(c,wu,n)?-1:0;
}
static int request(Conn *c,const char *path,const char *host,const char *body,uint32_t stream,char **result,size_t *result_len){
    uint8_t p[4096];int n=ml_h2_build_headers_frame(p,sizeof(p),"POST",path,host,"application/json",stream,false);
    if(n<0||record_send(c,p,n))return -1;
    n=ml_h2_build_data_frame(p,sizeof(p),(const uint8_t*)body,strlen(body),stream,true);
    if(n<0||record_send(c,p,n))return -1;
    char *out=malloc(CAP+1);if(!out)return -1;
    size_t total=0;
    int is_map=!strcmp(path,"/machine/map");
    for(unsigned i=0;i<2048;i++){
        if(ensure(c,9)){fprintf(stderr,"%s: response read ended (%lu bytes collected)\n",path,(unsigned long)total);break;}
        uint8_t *b=c->buf;size_t len=((size_t)b[0]<<16)|((size_t)b[1]<<8)|b[2];
        uint8_t typ=b[3],flags=b[4];uint32_t id=be32(b+5)&0x7fffffff;
        if(len>CAP-9||ensure(c,len+9))break;
        if(typ==7|| (typ==3&&id==stream)){
            fprintf(stderr,"%s: HTTP/2 %s (code %lu)\n",path,typ==7?"GOAWAY":"RST_STREAM",
                (unsigned long)(len>=(typ==7?8:4)?be32(b+9+(typ==7?4:0)):0));break;}
        if(id==stream&&typ==1)
            fprintf(stderr,"%s: response headers received%s.\n",path,(flags&1)?" (END_STREAM)":"");
        if(typ==4&&!(flags&1)){n=ml_h2_build_settings_ack(p,sizeof(p));if(n<0||record_send(c,p,n))break;}
        if(typ==6&&!(flags&1)&&id==0&&len==8){
            memcpy(p,b,17);p[4]=1;if(record_send(c,p,17))break;}
        if(id==3&&stream!=3){
            if((typ==0||typ==1)&&(flags&1))c->updates_closed=1;
            if(typ==3)c->updates_closed=1;
            if(typ==0){size_t off=0,pad=0;if(flags&8){if(!len)goto failed;off=1;pad=b[9];if(pad>len-1)goto failed;}
                if(updates_append(c,b+9+off,len-off-pad))goto failed;
                if(!(flags&1)&&flow_credit(c,3,len))goto failed;}
        }
        if(id==stream&&typ==0){size_t off=0,pad=0;if(flags&8){if(!len)break;off=1;pad=b[9];if(pad>len-1)break;}
            size_t pay=len-off-pad;if(pay>CAP-total)break;memcpy(out+total,b+9+off,pay);total+=pay;
            /* Maintain connection and stream receive windows. */
            if(len&&!(flags&1)){for(int idx=0;idx<2;idx++){uint32_t sid=idx?stream:0;
                uint8_t wu[13]={0,0,4,8,0,(uint8_t)(sid>>24),(uint8_t)(sid>>16),(uint8_t)(sid>>8),(uint8_t)sid,
                    (uint8_t)(len>>24),(uint8_t)(len>>16),(uint8_t)(len>>8),(uint8_t)len};
                if(record_send(c,wu,sizeof(wu)))goto failed;}}}
        consume(c,len+9);
        if(is_map&&total){int ready=map_has_node(out,total);if(ready==1){out[total]=0;*result=out;*result_len=total;return 0;}
            if(ready<0&&total>=4){fprintf(stderr,"Map response format invalid (body %lu bytes).\n",(unsigned long)total);goto failed;}}
        if(id==stream&&(typ==0||typ==1)&&(flags&1)){out[total]=0;*result=out;*result_len=total;return 0;}
    }
failed:free(out);return -1;
}
typedef struct {Conn *c;const char *host;char nodekey[80];char discokey[80];const cJSON *initial;uint32_t next_stream;} RegionUpdate;
static int same_field(const cJSON*a,const cJSON*b,const char*name){
    const cJSON*x=cJSON_GetObjectItemCaseSensitive(a,name),*y=cJSON_GetObjectItemCaseSensitive(b,name);
    if(!x&&!y)return 1;if(!x||!y)return 0;return cJSON_Compare(x,y,1);
}
static int changed_node(const cJSON *a,const cJSON *b){
    const char*fields[]={"Key","Addresses","HomeDERP","DERP","Expired","KeyExpiry","AllowedIPs","PrimaryRoutes","Name"};
    if(!a||!b)return 1;
    for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++)if(!same_field(a,b,fields[i]))return 1;
    return 0;
}
static const cJSON *find_peer_id(const cJSON*map,const cJSON*id){
    if(!cJSON_IsNumber(id))return NULL;
    const cJSON*lists[2]={cJSON_GetObjectItemCaseSensitive(map,"Peers"),cJSON_GetObjectItemCaseSensitive(map,"PeersChanged")};
    for(int i=0;i<2;i++){const cJSON*p=NULL;cJSON_ArrayForEach(p,lists[i]){
        const cJSON*x=cJSON_GetObjectItemCaseSensitive(p,"ID");if(cJSON_IsNumber(x)&&x->valuedouble==id->valuedouble)return p;
    }}return NULL;
}
static int route_map_changed(const cJSON *initial,const cJSON *j){
    if(!cJSON_IsObject(j))return 1;
    const cJSON *v=cJSON_GetObjectItemCaseSensitive(j,"TKAInfo");if(v&&!cJSON_IsNull(v))return 1;
    const char *policy[]={"DERPMap","PacketFilter","PacketFilters","DNSConfig"};
    for(unsigned i=0;i<sizeof(policy)/sizeof(policy[0]);i++){v=cJSON_GetObjectItemCaseSensitive(j,policy[i]);if(v&&!cJSON_IsNull(v)&&!same_field(initial,j,policy[i]))return 1;}
    v=cJSON_GetObjectItemCaseSensitive(j,"Node");if(v&&!cJSON_IsNull(v)&&changed_node(cJSON_GetObjectItemCaseSensitive(initial,"Node"),v))return 1;
    v=cJSON_GetObjectItemCaseSensitive(j,"PeersRemoved");if(cJSON_GetArraySize(v)>0)return 1;
    v=cJSON_GetObjectItemCaseSensitive(j,"Peers");if(v&&!cJSON_IsNull(v)&&!same_field(initial,j,"Peers"))return 1;
    const cJSON *p=NULL;cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(j,"PeersChanged")){
        const cJSON *old=find_peer_id(initial,cJSON_GetObjectItemCaseSensitive(p,"ID"));
        if(changed_node(old,p)||!same_field(old,p,"DiscoKey"))return 1;
    }
    cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(j,"PeersChangedPatch")){
        const char*fields[]={"Key","DERPRegion","KeyExpiry","NodeKeySignature","DiscoKey","AllowedIPs","PrimaryRoutes","Addresses","Name"};
        for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++){v=cJSON_GetObjectItemCaseSensitive(p,fields[i]);if(v&&!cJSON_IsNull(v))return 1;}
    }
    return 0;
}
static void update_presence(cJSON *node,const cJSON *value){
    if(!node||!cJSON_IsBool(value))return;
    cJSON *old=cJSON_GetObjectItemCaseSensitive(node,"Online");
    if(old && cJSON_Compare(old,value,1))return;
    cJSON_DeleteItemFromObjectCaseSensitive(node,"Online");
    cJSON_AddBoolToObject(node,"Online",cJSON_IsTrue(value));
    legacy_presence_changed=1;
}
static void update_endpoints(const cJSON *initial,const cJSON *j){
    const cJSON *p=NULL;
    cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(j,"OnlineChange")){
        if(!p->string || !*p->string || strspn(p->string,"0123456789")!=strlen(p->string))continue;
        cJSON *id=cJSON_CreateNumber(strtod(p->string,NULL));
        update_presence((cJSON*)find_peer_id(initial,id),p);
        cJSON_Delete(id);
    }
    cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(j,"PeersChanged")){
        cJSON *old=(cJSON*)find_peer_id(initial,cJSON_GetObjectItemCaseSensitive(p,"ID"));
        update_presence(old,cJSON_GetObjectItemCaseSensitive(p,"Online"));
        const cJSON *e=cJSON_GetObjectItemCaseSensitive(p,"Endpoints");
        if(old&&cJSON_IsArray(e)){cJSON *copy=cJSON_Duplicate(e,1);if(copy){cJSON_DeleteItemFromObjectCaseSensitive(old,"Endpoints");cJSON_AddItemToObject(old,"Endpoints",copy);}}
    }
    cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(j,"PeersChangedPatch")){
        cJSON *old=(cJSON*)find_peer_id(initial,cJSON_GetObjectItemCaseSensitive(p,"NodeID"));
        update_presence(old,cJSON_GetObjectItemCaseSensitive(p,"Online"));
        const cJSON *e=cJSON_GetObjectItemCaseSensitive(p,"Endpoints");
        if(old&&cJSON_IsArray(e)){cJSON *copy=cJSON_Duplicate(e,1);if(copy){cJSON_DeleteItemFromObjectCaseSensitive(old,"Endpoints");cJSON_AddItemToObject(old,"Endpoints",copy);}}
    }
}
static int process_updates(RegionUpdate*u){
    Conn*c=u->c;if(c->updates_closed)return 1;
    while(c->updates_len>=4){uint32_t n=le32(c->updates);
        if(!n||n>CAP-4)return 1;
        if(c->updates_len<n+4)return 0;
        cJSON*j=cJSON_ParseWithLength((char*)c->updates+4,n);int changed=route_map_changed(u->initial,j);if(!changed)update_endpoints(u->initial,j);cJSON_Delete(j);
        if(changed)return 1;
        memmove(c->updates,c->updates+4+n,c->updates_len-4-n);c->updates_len-=4+n;
    }return 0;
}
static int control_pump(void *arg){
    RegionUpdate*u=arg;Conn*c=u->c;if(process_updates(u))return 1;
    struct timeval io_timeout={2,0};setsockopt(c->fd,SOL_SOCKET,SO_RCVTIMEO,&io_timeout,sizeof(io_timeout));
    for(int i=0;i<32;i++){
        if(c->fd<0||c->fd>=FD_SETSIZE)return 1;
        if(c->size<9){fd_set f;FD_ZERO(&f);FD_SET(c->fd,&f);struct timeval t={0,0};int ready=select(c->fd+1,&f,NULL,NULL,&t);
            if(ready<0)return errno==EINTR?0:1;if(ready==0)return 0;
            if(ensure(c,9))return 1;}
        uint8_t *b=c->buf;size_t len=((size_t)b[0]<<16)|((size_t)b[1]<<8)|b[2];
        uint8_t typ=b[3],flags=b[4];uint32_t sid=be32(b+5)&0x7fffffff;
        if(len>CAP-9||ensure(c,len+9))return 1;
        if(typ==7||(typ==3&&sid==3))return 1;
        uint8_t reply[17];int n;
        if(typ==4&&!(flags&1)){n=ml_h2_build_settings_ack(reply,sizeof(reply));if(n<0||record_send(c,reply,n))return 1;}
        else if(typ==6&&!(flags&1)&&len==8&&sid==0){memcpy(reply,b,17);reply[4]=1;if(record_send(c,reply,17))return 1;}
        if(sid==3){
            if((typ==0||typ==1)&&(flags&1))return 1;
            if(typ==0){size_t off=0,pad=0;if(flags&8){if(!len)return 1;off=1;pad=b[9];if(pad>len-1)return 1;}
                if(updates_append(c,b+9+off,len-off-pad)||flow_credit(c,3,len))return 1;}
        }
        consume(c,len+9);if(process_updates(u))return 1;
    }
    return 0;
}
static int advertise_direct(void *ctx,int region,const LegacyEndpoints *endpoints){
    RegionUpdate *u=ctx;cJSON *m=cJSON_CreateObject();cJSON_AddNumberToObject(m,"Version",PROTO);
    cJSON_AddStringToObject(m,"NodeKey",u->nodekey);cJSON_AddStringToObject(m,"DiscoKey",u->discokey);
    cJSON_AddBoolToObject(m,"Stream",0);cJSON_AddBoolToObject(m,"OmitPeers",1);
    if(endpoints){cJSON *ep=cJSON_AddArrayToObject(m,"Endpoints"),*types=cJSON_AddArrayToObject(m,"EndpointTypes");
        for(unsigned i=0;i<endpoints->count;i++){char addr[32];snprintf(addr,sizeof(addr),"%s:%u",inet_ntoa(endpoints->addr[i].sin_addr),ntohs(endpoints->addr[i].sin_port));
            cJSON_AddItemToArray(ep,cJSON_CreateString(addr));cJSON_AddItemToArray(types,cJSON_CreateNumber(0));}}
    cJSON_AddStringToObject(m,"Compress","");hostinfo(m);
    cJSON *info=cJSON_GetObjectItemCaseSensitive(m,"Hostinfo");
    cJSON *net=cJSON_AddObjectToObject(info,"NetInfo");cJSON_AddNumberToObject(net,"PreferredDERP",region);
    char *body=cJSON_PrintUnformatted(m);cJSON_Delete(m);if(!body)return -1;
    char *res=NULL;size_t size=0;int r=request(u->c,"/machine/map",u->host,body,(u->next_stream?u->next_stream:5),&res,&size);u->next_stream=(u->next_stream?u->next_stream:5)+2;free(body);free(res);
    if(!r)printf("Advertised preferred DERP region %d to coordinator.\n",region);
    return r;
}
static int advertise_region(void *ctx,int region){return advertise_direct(ctx,region,NULL);}
static int reg(Conn *c,const char *host,const uint8_t *node,const uint8_t *challenge,int has,const char *target,int derp_only,int tun_mode,int mesh_mode,const LegacyMeshOptions *opts){
    uint8_t pub[32];char h[65],key[80];x25519_base(pub,node,1);hex(pub,h);snprintf(key,sizeof(key),"nodekey:%s",h);
    cJSON *root=cJSON_CreateObject();cJSON_AddNumberToObject(root,"Version",PROTO);cJSON_AddStringToObject(root,"NodeKey",key);
    hostinfo(root);
    if(has){uint8_t resp[32];x25519(resp,node,challenge,1);
        /* Reject a low-order challenge, producing an all-zero shared secret. */
        unsigned nz=0;for(int i=0;i<32;i++)nz|=resp[i];if(!nz){cJSON_Delete(root);return -1;}
        hex(resp,h);crypto_zero(resp,32);snprintf(key,sizeof(key),"chalresp:%s",h);
        cJSON_AddStringToObject(root,"NodeKeyChallengeResponse",key);
    }
    char *body=cJSON_PrintUnformatted(root);cJSON_Delete(root);if(!body)return -1;
    char *response=NULL;size_t size=0;int r=request(c,"/machine/register",host,body,1,&response,&size);free(body);
    if(r)return -1;
    cJSON *j=cJSON_Parse(response);free(response);if(!j){fprintf(stderr,"Register response was not JSON.\n");return -1;}
    const char *err=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(j,"Error"));
    const char *url=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(j,"AuthURL"));
    if(err&&*err){fprintf(stderr,"Registration rejected by coordinator.\n");r=-1;}
    else if(url&&*url){if(strncmp(url,"https://",8)){fprintf(stderr,"Unsafe non-HTTPS login URL refused.\n");r=-1;}else{
        printf("Login URL (open on a modern browser after checking the domain):\n%s\n",url);
        puts("After approving, rerun with the same identity file. This does NOT enable a VPN.");}}
    else if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(j,"MachineAuthorized"))){
        puts("Coordinator reports MachineAuthorized; requesting streaming network map.");
        snprintf(key,sizeof(key),"nodekey:%s",(hex(pub,h),h));
        cJSON *m=cJSON_CreateObject();cJSON_AddNumberToObject(m,"Version",PROTO);cJSON_AddStringToObject(m,"NodeKey",key);
        /* Modern control protocol v131: Stream=true is read-only. No endpoints
           advertised and no deprecated ReadOnly flag. Disco public key is
           independently generated for this diagnostic session. */
        uint8_t disco_secret[32],disco_pub[32];legacy_disco_key_derive(node,disco_secret);
        x25519_base(disco_pub,disco_secret,1);crypto_zero(disco_secret,32);
        hex(disco_pub,h);snprintf(key,sizeof(key),"discokey:%s",h);
        cJSON_AddStringToObject(m,"DiscoKey",key);
        RegionUpdate update={0};update.c=c;update.host=host;
        strcpy(update.discokey,key);hex(pub,h);snprintf(update.nodekey,sizeof(update.nodekey),"nodekey:%s",h);
        cJSON_AddBoolToObject(m,"Stream",1);
        cJSON_AddBoolToObject(m,"KeepAlive",1);
        cJSON_AddStringToObject(m,"Compress","");
        hostinfo(m);
        body=cJSON_PrintUnformatted(m);cJSON_Delete(m);
        if(!body){r=-1;}else{
            struct timeval tv={60,0};setsockopt(c->fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
            response=NULL;size=0;
            r=request(c,"/machine/map",host,body,3,&response,&size);free(body);
            if(!r){
                printf("Map response: %lu bytes.\n",(unsigned long)size);
                size_t pos=0;int found=0;
                while(size-pos>=4){
                    uint32_t n=le32((const uint8_t*)response+pos);
                    if(!n||n>size-pos-4)break;
                    cJSON *map=cJSON_ParseWithLength(response+pos+4,n);
                    cJSON *addrs=cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(map,"Node"),"Addresses");
                    if(cJSON_IsArray(addrs)&&cJSON_GetArraySize(addrs)>0){
                        cJSON *a=NULL;cJSON_ArrayForEach(a,addrs){const char *v=cJSON_GetStringValue(a);if(v){printf("Assigned node address: %s\n",v);found=1;}}
                        printf("Peer count in initial map: %d\n",cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"Peers"))+cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"PeersChanged")));
                        if(mesh_mode&&found){
                            update.initial=map;
                            size_t next=pos+4+n;
                            if(next<size&&updates_append(c,(uint8_t*)response+next,size-next))r=-1;
                            else r=legacy_mesh_run(map,node,advertise_direct,control_pump,&update,opts);
                        }else if(target&&found)r=legacy_ping_map(map,node,target,derp_only,tun_mode,advertise_region,&update);
                        cJSON_Delete(map);break;
                    }
                    cJSON_Delete(map);pos+=4+n;
                }
                if(!found){fprintf(stderr,"Map ended without an assigned node address.\n");r=-1;}
                free(response);
            }
        }
        if(!tun_mode&&!mesh_mode)puts("No WireGuard tunnel installed; no tailnet traffic routed.");
    }else{fprintf(stderr,"Unrecognized or unauthorized register response.\n");r=-1;}
    cJSON_Delete(j);return r;
}
static void mesh_stop(int sig){(void)sig;legacy_mesh_stopping=1;}
int main(int argc,char **argv){
    setvbuf(stdout,NULL,_IOLBF,0);
    signal(SIGPIPE,SIG_IGN);
    if(argc>=2&&!strcmp(argv[1],"resolve")){
        if(argc!=4&&argc!=5)return 2;
        char *end=NULL;unsigned long port=strtoul(argv[2],&end,10);
        if(!end||*end||!port||port>65535)return 2;
        return legacy_dns_query_cli((unsigned)port,argv[3],argc==5?argv[4]:"A")?1:0;
    }
    if(argc==2&&!strcmp(argv[1],"utun-probe"))return probe_utun();
    if(argc<2|| (strcmp(argv[1],"probe")&&strcmp(argv[1],"register")&&strcmp(argv[1],"ping")&&strcmp(argv[1],"ping-derp")&&strcmp(argv[1],"up-derp")&&strcmp(argv[1],"up"))){fprintf(stderr,"usage: %s probe [host port server-pin-hex]\n       %s register identity-file [host port server-pin-hex]\n       %s utun-probe\n       %s ping|ping-derp|up-derp identity-file peer-ip [host port server-pin-hex]\n       %s up identity-file [--ipv6] [--magic-dns] [--derp-only] [--accept-routes] [--exit-node IP] [host port server-pin-hex]\n",argv[0],argv[0],argv[0],argv[0],argv[0]);return 2;}
    int mesh_mode=!strcmp(argv[1],"up");if(mesh_mode){signal(SIGINT,mesh_stop);signal(SIGTERM,mesh_stop);}int tun_mode=!strcmp(argv[1],"up-derp");int derp_only=tun_mode||!strcmp(argv[1],"ping-derp");int ping=derp_only||!strcmp(argv[1],"ping"),registration=mesh_mode||ping||!strcmp(argv[1],"register"),idx=ping?4:registration?3:2;
    LegacyMeshOptions opts={0};
    if(mesh_mode){int i=3;
        while(i<argc&&!strncmp(argv[i],"--",2)){
            if(!strcmp(argv[i],"--ipv6"))opts.ipv6=1;
            else if(!strcmp(argv[i],"--magic-dns"))opts.magic_dns=1;
            else if(!strcmp(argv[i],"--accept-routes"))opts.accept_routes=1;
            else if(!strcmp(argv[i],"--derp-only"))opts.derp_only=1;
            else if(!strcmp(argv[i],"--exit-node")&&i+1<argc)opts.exit_node=argv[++i];
            else{fprintf(stderr,"Unknown mesh option.\n");return 2;}i++;
        }idx=i;
        if(opts.exit_node&&(opts.ipv6||!getenv("LEGACYTAIL_EXPERIMENTAL_EXIT")||strcmp(getenv("LEGACYTAIL_EXPERIMENTAL_EXIT"),"1"))){
            fprintf(stderr,"IPv4-only experimental exit requires LEGACYTAIL_EXPERIMENTAL_EXIT=1 and no --ipv6.\n");return 2;
        }
    }
    if(argc<idx||(argc!=idx&&argc!=idx+3)){fprintf(stderr,"invalid arguments\n");return 2;}
    const char *host=argc==idx?HOST:argv[idx],*port=argc==idx?"80":argv[idx+1],*pinstr=argc==idx?PIN:argv[idx+2];
    if(!*host||strlen(host)>100||strspn(host,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-")!=strlen(host)){fprintf(stderr,"Invalid host.\n");return 2;}
    uint8_t pin[32],keys[64],challenge[32];int has=0;
    if(unhex(pinstr,pin)){fprintf(stderr,"Pin must be 64 hex characters from a trusted server key source.\n");return 2;}
    if(registration){if(identity(argv[2],keys))return 1;}else esp_fill_random(keys,sizeof(keys));
    int rc=0;
    do{
        Conn *c=calloc(1,sizeof(*c));if(!c){rc=-1;break;}
        c->fd=dial(host,port);rc=c->fd<0?-1:handshake(c,host,pin,keys);
        if(!rc)rc=h2_settings(c,challenge,&has);
        opts.control_fd=c->fd;
        if(!rc&&registration)rc=reg(c,host,keys+32,challenge,has,ping?argv[3]:NULL,derp_only,tun_mode,mesh_mode,&opts);
        if(!rc&&!registration)puts("Control-plane probe passed. No account or routes changed.");
        if(c->fd>=0)close(c->fd);free(c->updates);crypto_zero(&c->ns,sizeof(c->ns));free(c);
        if(mesh_mode&&rc==LEGACY_MESH_REFRESH&&!legacy_mesh_stopping){puts("Reconnecting to coordinator in 3 seconds.");sleep(3);}
    }while(mesh_mode&&rc==LEGACY_MESH_REFRESH&&!legacy_mesh_stopping);
    if(rc&&!legacy_mesh_stopping)fprintf(stderr,"Requested control-plane operation incomplete (VPN not connected).\n");
    crypto_zero(keys,sizeof(keys));return rc&&!legacy_mesh_stopping?1:0;
}
