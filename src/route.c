#include "legacy_tun.h"
#include <stdio.h>
#ifdef __APPLE__
#include <sys/socket.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
/* XNU BSD routing ABI, version 5. Public SDK omits net/route.h. */
struct legacy_rtmsg {
    uint16_t len;uint8_t version,type;uint16_t index;
    int32_t flags,addrs,pid,seq,error,use;uint32_t inits;
    uint32_t metrics[14];
};
int legacy_route_host(const char *name,const char *ip,int add){
    unsigned idx=if_nametoindex(name);if(!idx||idx>65535)return -1;
    struct {struct legacy_rtmsg h;struct sockaddr_in dst;struct sockaddr_dl gw;} req;
    memset(&req,0,sizeof(req));req.h.len=sizeof(req);req.h.version=5;req.h.type=add?1:2;
    req.h.index=(uint16_t)idx;req.h.flags=0x1|0x4|0x800;req.h.addrs=0x1|0x2;
    req.h.pid=getpid();req.h.seq=1;req.dst.sin_len=sizeof(req.dst);req.dst.sin_family=AF_INET;
    if(inet_pton(AF_INET,ip,&req.dst.sin_addr)!=1)return -1;
    req.gw.sdl_len=sizeof(req.gw);req.gw.sdl_family=AF_LINK;req.gw.sdl_index=idx;
    int fd=socket(PF_ROUTE,SOCK_RAW,0);if(fd<0){perror("route socket");return -1;}
    struct timeval tv={2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    int rc=-1;
    // Kernel must reject an existing route; do not delete or replace it.
    if(write(fd,&req,sizeof(req))!=(ssize_t)sizeof(req)){if(add)perror("route add");goto done;}
    for(int tries=0;tries<16;tries++){
        uint8_t buf[2048];ssize_t n=read(fd,buf,sizeof(buf));if(n<(ssize_t)sizeof(struct legacy_rtmsg))break;
        struct legacy_rtmsg h;memcpy(&h,buf,sizeof(h));
        if(h.pid!=req.h.pid||h.seq!=1)continue;
        if(h.error){if(add)fprintf(stderr,"Cannot add host route %s: %s\n",ip,strerror(h.error));break;}
        rc=0;break;
    }
done:close(fd);return rc;
}
#else
int legacy_route_host(const char *name,const char *ip,int add){(void)name;(void)ip;(void)add;return -1;}
#endif
