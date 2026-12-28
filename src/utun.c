#include <stdio.h>
#include "legacy_tun.h"
#include "legacy_ipv6.h"
#ifdef __APPLE__
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
/* Darwin kernel control ABI, checked against XNU 2050.18.24 bsd/sys/kern_control.h.
   Private headers are absent in the public iPhoneOS SDK. */
#define LEGACY_SYSPROTO_CONTROL 2
#define LEGACY_AF_SYS_CONTROL 2
struct legacy_ctl_info { uint32_t ctl_id; char ctl_name[96]; };
struct legacy_sockaddr_ctl {
    uint8_t sc_len, sc_family; uint16_t ss_sysaddr;
    uint32_t sc_id, sc_unit, sc_reserved[5];
};
#define LEGACY_CTLIOCGINFO _IOWR('N',3,struct legacy_ctl_info)
#define LEGACY_UTUN_NAME "com.apple.net.utun_control"
#define LEGACY_UTUN_OPT_IFNAME 2
static int open_utun(char *out,size_t cap) {
    int fd=socket(PF_SYSTEM,SOCK_DGRAM,LEGACY_SYSPROTO_CONTROL);
    if(fd<0){perror("PF_SYSTEM socket");return -1;}
    struct legacy_ctl_info info; memset(&info,0,sizeof(info));
    strncpy(info.ctl_name,LEGACY_UTUN_NAME,sizeof(info.ctl_name)-1);
    if(ioctl(fd,LEGACY_CTLIOCGINFO,&info)<0){perror("CTLIOCGINFO");close(fd);return -1;}
    struct legacy_sockaddr_ctl sa;memset(&sa,0,sizeof(sa));
    sa.sc_len=sizeof(sa);sa.sc_family=AF_SYSTEM;
    sa.ss_sysaddr=LEGACY_AF_SYS_CONTROL;sa.sc_id=info.ctl_id;sa.sc_unit=0;
    if(connect(fd,(struct sockaddr*)&sa,sizeof(sa))<0){perror("utun connect");close(fd);return -1;}
    char name[32]={0};socklen_t len=sizeof(name);
    if(getsockopt(fd,LEGACY_SYSPROTO_CONTROL,LEGACY_UTUN_OPT_IFNAME,name,&len)<0){
        perror("utun name");close(fd);return -1;
    }
    name[sizeof(name)-1]=0;
    if(strlen(name)>=cap){close(fd);return -1;}strcpy(out,name);return fd;
}
int probe_utun(void){
    char name[32];int fd=open_utun(name,sizeof(name));if(fd<0)return 1;
    printf("Created %s; closing immediately (no IP, DNS or routes changed).\n",name);
    close(fd);return 0;
}
static void filladdr(struct sockaddr *sa,struct in_addr addr){
    struct sockaddr_in *s=(struct sockaddr_in*)sa;memset(s,0,sizeof(*s));s->sin_len=sizeof(*s);
    s->sin_family=AF_INET;s->sin_addr=addr;
}
int legacy_utun_open(const char *src,const char *dst,char *name,size_t cap){
    struct in_addr local,peer,mask;
    if(inet_pton(AF_INET,src,&local)!=1||inet_pton(AF_INET,dst,&peer)!=1)return -1;
    mask.s_addr=htonl(0xffffffffu);
    struct ifaddrs *all=NULL;if(getifaddrs(&all)){perror("getifaddrs");return -1;}
    for(struct ifaddrs *i=all;i;i=i->ifa_next){if(i->ifa_addr&&i->ifa_addr->sa_family==AF_INET){
        struct sockaddr_in *a=(struct sockaddr_in*)i->ifa_addr;
        if(a->sin_addr.s_addr==local.s_addr||a->sin_addr.s_addr==peer.s_addr){
            fprintf(stderr,"Existing interface already has local/peer IPv4; refusing to change it.\n");freeifaddrs(all);return -1;}}}
    freeifaddrs(all);
    int fd=open_utun(name,cap);if(fd<0)return -1;
    int s=socket(AF_INET,SOCK_DGRAM,0);if(s<0){close(fd);return -1;}
    struct ifreq req;memset(&req,0,sizeof(req));strncpy(req.ifr_name,name,IFNAMSIZ-1);req.ifr_mtu=1280;
    if(ioctl(s,SIOCSIFMTU,&req)){perror("SIOCSIFMTU");goto fail;}
    struct ifaliasreq alias;memset(&alias,0,sizeof(alias));strncpy(alias.ifra_name,name,IFNAMSIZ-1);
    filladdr(&alias.ifra_addr,local);filladdr(&alias.ifra_broadaddr,peer);filladdr(&alias.ifra_mask,mask);
    if(ioctl(s,SIOCAIFADDR,&alias)){perror("SIOCAIFADDR /32 point-to-point");goto fail;}
    memset(&req,0,sizeof(req));strncpy(req.ifr_name,name,IFNAMSIZ-1);
    if(ioctl(s,SIOCGIFFLAGS,&req)){perror("SIOCGIFFLAGS");goto fail;}
    req.ifr_flags|=IFF_UP;
    if(ioctl(s,SIOCSIFFLAGS,&req)){perror("SIOCSIFFLAGS");goto fail;}
    if(fcntl(fd,F_SETFL,O_NONBLOCK)){perror("utun nonblock");goto fail;}
    close(s);printf("Created %s: %s -> %s /32, MTU 1280.\n",name,src,dst);return fd;
fail:close(s);close(fd);return -1;
}
int legacy_tun_recv(int fd,uint8_t *packet,size_t max){
    uint8_t b[1284];ssize_t n=read(fd,b,sizeof(b));
    if(n<=4||n-4>(ssize_t)max)return -1;
    uint32_t family;memcpy(&family,b,4);if(ntohl(family)!=AF_INET)return -1;
    memcpy(packet,b+4,n-4);return (int)n-4;
}
int legacy_tun_send(int fd,const uint8_t *packet,size_t len){
    uint8_t b[1284];if(len>1280)return -1;uint32_t family=htonl(AF_INET);
    memcpy(b,&family,4);memcpy(b+4,packet,len);
    return write(fd,b,len+4)==(ssize_t)(len+4)?0:-1;
}
int legacy_tun_recv_any(int fd,uint8_t *packet,size_t max){
    uint8_t frame[1284];ssize_t n=read(fd,frame,sizeof(frame));if(n<=4)return -1;
    uint32_t family;memcpy(&family,frame,4);family=ntohl(family);
    if(family==AF_INET6)return legacy_ipv6_utun_decode(frame,(size_t)n,packet,max);
    if(family!=AF_INET||n-4>(ssize_t)max||frame[4]>>4!=4)return -1;
    memcpy(packet,frame+4,n-4);return (int)n-4;
}
int legacy_tun_send_any(int fd,const uint8_t *packet,size_t len){
    if(!len)return -1;
    if(packet[0]>>4==4)return legacy_tun_send(fd,packet,len);
    uint8_t frame[1284];int n=legacy_ipv6_utun_encode(packet,len,frame,sizeof(frame));
    return n>0&&write(fd,frame,n)==(ssize_t)n?0:-1;
}
#else
int probe_utun(void) {fprintf(stderr,"utun probe requires Darwin/iOS.\n");return 1;}
int legacy_utun_open(const char *src,const char *dst,char *name,size_t cap){(void)src;(void)dst;(void)name;(void)cap;return -1;}
int legacy_tun_recv(int fd,uint8_t*p,size_t n){(void)fd;(void)p;(void)n;return -1;}
int legacy_tun_send(int fd,const uint8_t*p,size_t n){(void)fd;(void)p;(void)n;return -1;}
int legacy_tun_recv_any(int fd,uint8_t*p,size_t n){(void)fd;(void)p;(void)n;return -1;}
int legacy_tun_send_any(int fd,const uint8_t*p,size_t n){(void)fd;(void)p;(void)n;return -1;}
#endif
