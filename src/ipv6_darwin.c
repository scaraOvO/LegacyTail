#include "legacy_ipv6.h"
#include <errno.h>
#ifdef __APPLE__
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
/* XNU 2050.18.24 bsd/netinet6/in6_var.h: public iOS SDK omits this
 * ioctl declaration. time_t is 32-bit for armv7 and native on macOS. */
struct legacy_in6_lifetime { time_t expire,preferred;uint32_t valid,prefer; };
struct legacy_in6_alias {
    char name[IFNAMSIZ];
    struct sockaddr_in6 addr,dst,mask;
    int flags;
    struct legacy_in6_lifetime lifetime;
};
#define LEGACY_SIOCAIFADDR_IN6 _IOW('i',26,struct legacy_in6_alias)
#define LEGACY_IN6_IFF_NODAD 0x20
#if defined(__arm__)
typedef char legacy_in6_alias_abi[(sizeof(struct legacy_in6_alias)==120)?1:-1];
typedef char legacy_in6_ioctl_abi[(LEGACY_SIOCAIFADDR_IN6==0x8078691aUL)?1:-1];
#endif
static void fill(struct sockaddr_in6 *sa,const uint8_t bytes[16]){
    memset(sa,0,sizeof(*sa));sa->sin6_len=sizeof(*sa);sa->sin6_family=AF_INET6;
    memcpy(&sa->sin6_addr,bytes,16);
}
int legacy_ipv6_utun_config(const char *name,const char *local,const char *peer){
    uint8_t a[16],b[16],mask[16];
    if(!name||strlen(name)>=IFNAMSIZ||strncmp(name,"utun",4)||!if_nametoindex(name)||
       !legacy_ipv6_node_addr(local,a)||!legacy_ipv6_node_addr(peer,b)||!memcmp(a,b,16)){
        errno=EINVAL;return -1;
    }
    struct ifaddrs *all=NULL;
    if(getifaddrs(&all))return -1;
    for(struct ifaddrs *i=all;i;i=i->ifa_next)if(i->ifa_addr&&i->ifa_addr->sa_family==AF_INET6){
        const struct sockaddr_in6 *sa=(const struct sockaddr_in6*)i->ifa_addr;
        if(!memcmp(&sa->sin6_addr,a,16)||!memcmp(&sa->sin6_addr,b,16)){
            freeifaddrs(all);errno=EADDRINUSE;return -1;
        }
    }
    freeifaddrs(all);
    struct legacy_in6_alias req;
    memset(&req,0,sizeof(req));strcpy(req.name,name);memset(mask,255,16);
    fill(&req.addr,a);fill(&req.dst,b);fill(&req.mask,mask);
    req.flags=LEGACY_IN6_IFF_NODAD;
    req.lifetime.valid=req.lifetime.prefer=UINT32_MAX;
    int fd=socket(AF_INET6,SOCK_DGRAM,0);if(fd<0)return -1;
    int r=ioctl(fd,LEGACY_SIOCAIFADDR_IN6,&req),saved=errno;
    close(fd);errno=saved;return r;
}
/* XNU BSD PF_ROUTE routing message v5, 32-bit metrics and 4-byte padding. */
struct legacy_v6_rtmsg {
    uint16_t len;uint8_t version,type;uint16_t index;
    int32_t flags,addrs,pid,seq,error,use;uint32_t inits;
    uint32_t metrics[14];
};
#define ROUND4(n) (((n)+3u)&~3u)
int legacy_ipv6_route_host(const char *name,const char *ip,int add){
    uint8_t a[16];
    unsigned idx;
    if(!name||strncmp(name,"utun",4)||!(idx=if_nametoindex(name))||idx>65535||
       !legacy_ipv6_node_addr(ip,a)){errno=EINVAL;return -1;}
    struct legacy_v6_rtmsg h;
    struct sockaddr_in6 dst;
    struct sockaddr_dl gw;
    uint8_t req[sizeof(h)+ROUND4(sizeof(dst))+ROUND4(sizeof(gw))];
    memset(&h,0,sizeof(h));memset(&gw,0,sizeof(gw));memset(req,0,sizeof(req));
    h.len=sizeof(req);h.version=5;h.type=add?1:2;h.index=(uint16_t)idx;
    h.flags=0x1|0x4|0x800;h.addrs=0x1|0x2;h.pid=getpid();h.seq=1;
    fill(&dst,a);gw.sdl_len=sizeof(gw);gw.sdl_family=AF_LINK;gw.sdl_index=(uint16_t)idx;
    memcpy(req,&h,sizeof(h));memcpy(req+sizeof(h),&dst,sizeof(dst));
    memcpy(req+sizeof(h)+ROUND4(sizeof(dst)),&gw,sizeof(gw));
    int fd=socket(PF_ROUTE,SOCK_RAW,0);if(fd<0)return -1;
    struct timeval tv={2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    int rc=-1,saved=ETIMEDOUT;
    if(write(fd,req,sizeof(req))!=(ssize_t)sizeof(req)){saved=errno;goto done;}
    for(int tries=0;tries<16;tries++){
        uint8_t buf[2048];ssize_t n=read(fd,buf,sizeof(buf));
        if(n<(ssize_t)sizeof(h)){saved=n<0?errno:EIO;break;}
        struct legacy_v6_rtmsg reply;memcpy(&reply,buf,sizeof(reply));
        if(reply.version!=5||reply.pid!=h.pid||reply.seq!=h.seq||reply.type!=h.type)continue;
        saved=reply.error;if(!saved)rc=0;
        break;
    }
done:close(fd);errno=saved;return rc;
}
#else
int legacy_ipv6_utun_config(const char *name,const char *local,const char *peer){
    (void)name;(void)local;(void)peer;errno=ENOTSUP;return -1;
}
int legacy_ipv6_route_host(const char *name,const char *ip,int add){
    (void)name;(void)ip;(void)add;errno=ENOTSUP;return -1;
}
#endif
