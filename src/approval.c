// Invoked only by legacytaild. Never pass private registration output to mobile.
#include <CoreFoundation/CoreFoundation.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <stdio.h>
#include "service.h"
extern SInt32 CFUserNotificationDisplayAlert(CFTimeInterval,CFOptionFlags,CFURLRef,CFURLRef,CFURLRef,CFStringRef,CFStringRef,CFStringRef,CFStringRef,CFStringRef,CFOptionFlags *);
static int confirm(CFStringRef question, CFStringRef action, double seconds) {
    CFOptionFlags result=99;
    SInt32 error=CFUserNotificationDisplayAlert(seconds,0,NULL,NULL,NULL,CFSTR("LegacyTail"),question,
        CFSTR("取消"),action,NULL,&result);
    return !error && result==1;
}
static int enroll(void) {
    int f[2],status;
    if(pipe(f))return 1;
    pid_t p=fork();
    if(!p){
        close(f[0]);
        if(dup2(f[1],1)<0)_exit(1);
        close(f[1]);
        char *args[]={LT_EXEC,"register",LT_IDENTITY,NULL};
        char *env[]={"PATH=/usr/bin:/bin","HOME=/var/root",NULL};
        alarm(55);
        execve(LT_EXEC,args,env);_exit(1);
    }
    if(p<0)return 1;
    close(f[1]);
    FILE *in=fdopen(f[0],"r");
    if(!in)return 1;
    char line[1024],url[240]={0};
    int next=0,authorized=0;
    while(fgets(line,sizeof line,in)){
        if(next && strchr(line,'\n')){
            line[strcspn(line,"\r\n")]=0;
            const char *base="https://login.tailscale.com/a/";
            size_t len=strlen(base);
            if(!strncmp(line,base,len) && line[len] && strlen(line)<sizeof url &&
               strspn(line+len,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")==strlen(line+len))
                strcpy(url,line);
        }
        next=!strncmp(line,"Login URL (",11);
        if(!strncmp(line,"Coordinator reports MachineAuthorized;",38))authorized=1;
    }
    fclose(in);
    if(waitpid(p,&status,0)!=p || !WIFEXITED(status))return 1;
    if(authorized && !WEXITSTATUS(status))return 0;
    if(!url[0])return 1;
    CFStringRef question=CFStringCreateWithFormat(NULL,NULL,
        CFSTR("请在可信设备的浏览器打开以下私人链接，登录并批准这台 iPhone。请勿分享。\n\n%s\n\n完成后点“已批准”，再打开连接开关。"),url);
    if(!question)return 1;
    int done=confirm(question,CFSTR("已批准"),180);
    CFRelease(question);
    return done?3:2;
}
int main(int argc,char **argv){
    if(geteuid()!=0 || argc!=2)return 1;
    if(!strcmp(argv[1],"login")){
        if(!confirm(CFSTR("要使用此 iPhone 的设备身份登录 Tailscale 吗？仅在你刚刚点按登录时允许。"),CFSTR("登录"),30))return 2;
        return enroll();
    }
    if(!strcmp(argv[1],"strict"))return confirm(CFSTR("恢复所有 DERP 中继的 TLS 证书验证？"),CFSTR("恢复验证"),30)?0:2;
    if(!strcmp(argv[1],"test"))return confirm(CFSTR("关闭 DERP TLS 强制验证？仅控制端指定的中继可跳过验证。可能连接到冒充的中继。该设置重启后仍生效。若非本人操作，请取消。"),CFSTR("确认关闭"),30)?0:2;
    if(!strcmp(argv[1],"on"))return confirm(CFSTR("允许 LegacyTail 在每次开机时自动连接 VPN？"),CFSTR("开启"),30)?0:2;
    if(!strcmp(argv[1],"off"))return confirm(CFSTR("关闭 LegacyTail 的开机自动连接？"),CFSTR("关闭"),30)?0:2;
    return 1;
}
