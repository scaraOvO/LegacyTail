#include "legacy_route_darwin.h"
#include <string.h>

/* XNU 2050.18.24 bsd/net/route.h, bsd/net/if_dl.h, bsd/netinet/in.h.
 * rt_msghdr has 2-byte alignment padding before flags; 36-byte fixed fields
 * + fourteen 32-bit metrics = 92 bytes. sockaddr alignment is 4 bytes.
 * AF_INET=2, AF_LINK=18; RTA_DST=1, RTA_GATEWAY=2, RTA_NETMASK=4.
 * Use explicit wire offsets to avoid compiler layout/SDK differences. */
static void le16(uint8_t *b,uint16_t v){b[0]=(uint8_t)v;b[1]=(uint8_t)(v>>8);}
static void le32(uint8_t *b,uint32_t v){le16(b,(uint16_t)v);le16(b+2,(uint16_t)(v>>16));}
static void ipv4(uint8_t *b,uint32_t v){b[0]=(uint8_t)(v>>24);b[1]=(uint8_t)(v>>16);b[2]=(uint8_t)(v>>8);b[3]=(uint8_t)v;}
static void sockaddr4(uint8_t *b,uint32_t ip){b[0]=16;b[1]=2;ipv4(b+4,ip);}
size_t legacy_darwin_route_encode(uint8_t *out,size_t cap,int action,const legacy_rp_route *r,int32_t pid,int32_t seq){
    if(!out||!r||!r->ifindex||r->prefix.bits>32||!r->prefix.bits||
       !legacy_prefix4_contains(r->prefix,r->prefix.ip)||
       (action!=1&&action!=2&&action!=4)||seq<=0||pid<=0)return 0;
    int gateway=r->gateway!=0,host=r->prefix.bits==32;
    if(r->kind!=LEGACY_RP_BYPASS&&gateway)return 0;
    if(r->kind==LEGACY_RP_BYPASS&&!host)return 0;
    size_t n=92+16+(gateway?16:20)+(host?0:16);
    if(cap<n)return 0;
    memset(out,0,n);le16(out,(uint16_t)n);out[2]=5;out[3]=(uint8_t)action;
    le16(out+4,r->ifindex);
    le32(out+8,0x1|0x800|(host?0x4:0)|(gateway?0x2:0));
    le32(out+12,1|2|(host?0:4));le32(out+16,(uint32_t)pid);le32(out+20,(uint32_t)seq);
    sockaddr4(out+92,r->prefix.ip);
    if(gateway)sockaddr4(out+108,r->gateway);
    else {out[108]=20;out[109]=18;le16(out+110,r->ifindex);}
    if(!host)sockaddr4(out+108+(gateway?16:20),UINT32_MAX<<(32-r->prefix.bits));
    return n;
}

#ifdef __APPLE__
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
static uint16_t rd16(const uint8_t *b){return (uint16_t)(b[0]|((uint16_t)b[1]<<8));}
static uint32_t rd32(const uint8_t *b){return (uint32_t)rd16(b)|((uint32_t)rd16(b+2)<<16);}
int legacy_darwin_route_exchange(const uint8_t *request,size_t request_len,uint8_t *reply,size_t reply_cap,size_t *reply_len){
    if(!request||request_len<92||request_len>UINT16_MAX||request_len!=rd16(request)||
       request[2]!=5||rd32(request+16)!=(uint32_t)getpid()||!reply||reply_cap<92||!reply_len)return -1;
    *reply_len=0;
    int fd=socket(PF_ROUTE,SOCK_RAW,0);if(fd<0)return -1;
    struct timeval tv={2,0};int rc=-1;
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))||
       write(fd,request,request_len)!=(ssize_t)request_len)goto done;
    for(int i=0;i<32;i++){
        ssize_t n=read(fd,reply,reply_cap);
        if(n<92)break;
        if(reply[2]!=5||reply[3]!=request[3]||rd32(reply+16)!=rd32(request+16)||rd32(reply+20)!=rd32(request+20))continue;
        if(rd16(reply)!=(size_t)n)break;
        *reply_len=(size_t)n;rc=(int)rd32(reply+24);break;
    }
done:close(fd);return rc;
}
#else
int legacy_darwin_route_exchange(const uint8_t *request,size_t request_len,uint8_t *reply,size_t reply_cap,size_t *reply_len){
    (void)request;(void)request_len;(void)reply;(void)reply_cap;if(reply_len)*reply_len=0;return -1;
}
#endif
