/* Fixed command-line client for the root-owned Unix socket. */
#define _DEFAULT_SOURCE 1
#include "service.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef LT_TEST_BUILD
#define OWNER_UID (geteuid())
#else
#define OWNER_UID ((uid_t)0)
#endif
static int write_all(int fd,const void *buf,size_t n){
    const char *p=buf;
    while(n){ssize_t r=write(fd,p,n);if(r<0&&errno==EINTR)continue;if(r<=0)return -1;p+=r;n-=(size_t)r;}
    return 0;
}
static int migrate(void){
    if(geteuid()!=OWNER_UID){fputs("This operation requires root.\n",stderr);return 1;}
    int fd=open(LT_TEST_IDENTITY,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);struct stat s;
    if(fd<0||fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=OWNER_UID||(s.st_mode&077)||s.st_size!=64||s.st_nlink!=1){
        if(fd>=0)close(fd);
        fputs("Test identity missing or unsafe.\n",stderr);return 1;
    }
    unsigned char bytes[64];size_t got=0;
    while(got<sizeof(bytes)){ssize_t r=read(fd,bytes+got,sizeof(bytes)-got);if(r<0&&errno==EINTR)continue;if(r<=0)break;got+=r;}
    close(fd);int out=-1,rc=-1;
    if(got==sizeof(bytes)){
        out=open(LT_IDENTITY,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        if(out>=0){rc=write_all(out,bytes,sizeof(bytes));if(!rc)rc=fsync(out);close(out);if(rc)unlink(LT_IDENTITY);}
    }
    volatile unsigned char *wipe=bytes;for(size_t i=0;i<sizeof(bytes);i++)wipe[i]=0;
    if(rc){fputs("Could not copy identity (will not overwrite an existing one).\n",stderr);return 1;}
    puts("Identity copied to " LT_IDENTITY ". Original file preserved.");return 0;
}
int main(int argc,char **argv){
    if(argc!=2){fputs("Usage: legacytailctl status|start|stop|peers|autostart-on|autostart-off|insecure-on|insecure-off|migrate-test-identity\n",stderr);return 2;}
    if(!strcmp(argv[1],"migrate-test-identity"))return migrate();
    const char *const keys[]={"status","start","stop","peers","autostart-on","autostart-off","insecure-on","insecure-off"};
    const char *const commands[]={"STATUS\n","START\n","STOP\n","PEERS\n","AUTOSTART ON\n","AUTOSTART OFF\n","INSECURE ON\n","INSECURE OFF\n"};
    const char *cmd=NULL;
    for(unsigned i=0;i<sizeof(keys)/sizeof(keys[0]);i++)if(!strcmp(argv[1],keys[i]))cmd=commands[i];
    if(!cmd){fputs("Unknown command.\n",stderr);return 2;}
    struct stat s;
    if(lstat(LT_SOCKET,&s)||!S_ISSOCK(s.st_mode)||s.st_uid!=OWNER_UID||(s.st_mode&007)){
        fputs("Secure daemon control socket unavailable.\n",stderr);return 1;
    }
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0)return 1;
    struct sockaddr_un a;memset(&a,0,sizeof(a));a.sun_family=AF_UNIX;
#ifdef __APPLE__
    a.sun_len=sizeof(a);
#endif
    if(strlen(LT_SOCKET)>=sizeof(a.sun_path)){close(fd);return 1;}
    strcpy(a.sun_path,LT_SOCKET);struct timeval tv={3,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
    signal(SIGPIPE,SIG_IGN);
    if(connect(fd,(struct sockaddr*)&a,sizeof(a))||write_all(fd,cmd,strlen(cmd))){perror("daemon control");close(fd);return 1;}
    char buf[65536];size_t n=0;
    while(n<sizeof(buf)-1){ssize_t r=read(fd,buf+n,sizeof(buf)-1-n);if(r<0&&errno==EINTR)continue;if(r<=0)break;n+=r;if(memchr(buf,'\n',n))break;}
    close(fd);buf[n]=0;
    if(!n||buf[n-1]!='\n'||(strncmp(buf,"{\"ok\":true,",11)&&strncmp(buf,"{\"ok\":false,",12))){
        fputs("Invalid daemon response.\n",stderr);return 1;}
    fputs(buf,stdout);return strncmp(buf,"{\"ok\":true,",11)!=0;
}
