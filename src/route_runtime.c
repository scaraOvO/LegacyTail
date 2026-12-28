#include "legacy_route_runtime.h"
#include "legacy_route_darwin.h"
#include <string.h>
#include <stdint.h>
#ifdef __APPLE__
#include <sys/socket.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <stdio.h>
static uint16_t rd16(const uint8_t*b){return (uint16_t)(b[0]|(b[1]<<8));}
static uint32_t rd32(const uint8_t*b){return (uint32_t)rd16(b)|((uint32_t)rd16(b+2)<<16);}
static void le16(uint8_t*b,uint16_t v){b[0]=v;b[1]=v>>8;}
static void le32(uint8_t*b,uint32_t v){le16(b,v);le16(b+2,v>>16);}
static uint32_t be32(const uint8_t*b){return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];}
static void wr_ip(uint8_t*b,uint32_t v){b[0]=v>>24;b[1]=v>>16;b[2]=v>>8;b[3]=v;}
static int32_t seqnum=10;
static int maskbits(uint32_t mask){int bits=0;while(mask&0x80000000u){bits++;mask<<=1;}return mask?-1:bits;}
static int get_route(uint32_t ip,legacy_rp_route*out){
    uint8_t b[108]={0},reply[2048];size_t n;
    le16(b,sizeof(b));b[2]=5;b[3]=LEGACY_DARWIN_RTM_GET;le32(b+12,1);le32(b+16,getpid());le32(b+20,seqnum++);
    b[92]=16;b[93]=AF_INET;wr_ip(b+96,ip);
    if(legacy_darwin_route_exchange(b,sizeof(b),reply,sizeof(reply),&n)||n<92)return -1;
    uint32_t flags=rd32(reply+8),addrs=rd32(reply+12);
    if(!(flags&1))return -1;
    memset(out,0,sizeof(*out));out->ifindex=rd16(reply+4);if(!out->ifindex)return -1;
    uint32_t dst=0,mask=0;int gotdst=0,gotgw=0,gotmask=0;
    size_t pos=92;
    for(unsigned i=0;i<32;i++)if(addrs&(1u<<i)){
        if(pos+2>n)return -1;size_t len=reply[pos],step=len?(len+3)&~(size_t)3:4;
        if(!step||step>n-pos||len>n-pos)return -1;
        uint8_t family=reply[pos+1];
        if(i==0){if(family!=AF_INET||len<8)return -1;dst=be32(reply+pos+4);gotdst=1;}
        if(i==1){if(family==AF_INET&&len>=8){out->gateway=be32(reply+pos+4);gotgw=1;}
            else if(family==18&&len>=4){uint16_t idx=rd16(reply+pos+2);if(idx&&idx!=out->ifindex)return -1;gotgw=1;}}
        if(i==2){uint8_t m[4]={0};if(len>4){size_t k=len-4;if(k>4)k=4;memcpy(m,reply+pos+4,k);}mask=be32(m);gotmask=1;}
        pos+=step;
    }
    if(!gotdst||!gotgw)return -1;
    int bits=(flags&4)?32:gotmask?maskbits(mask):-1;if(bits<0)return -1;
    out->prefix.ip=dst;out->prefix.bits=bits;out->kind=LEGACY_RP_BYPASS;
    if(!legacy_prefix4_contains(out->prefix,ip))return -1;return 0;
}
int legacy_route_lookup_ipv4(uint32_t ip,legacy_rp_route *out){return get_route(ip,out);}
static int same_identity(const legacy_rp_route*a,const legacy_rp_route*b){
    return a->prefix.ip==b->prefix.ip&&a->prefix.bits==b->prefix.bits&&a->ifindex==b->ifindex&&a->gateway==b->gateway;
}
static int mutate(const legacy_rp_route*r,int type){
    uint8_t req[160],reply[2048];size_t n=legacy_darwin_route_encode(req,sizeof(req),type,r,getpid(),seqnum++),rn;
    if(!n)return -1;return legacy_darwin_route_exchange(req,n,reply,sizeof(reply),&rn);
}
int legacy_route_add_checked(void*ctx,const legacy_rp_route*r){
    (void)ctx;legacy_rp_route before;
    uint32_t ip=r->prefix.ip+(r->prefix.bits<32?1:0);
    int had_prior=get_route(ip,&before)==0;
    if(had_prior&&before.prefix.ip==r->prefix.ip&&before.prefix.bits==r->prefix.bits)return -1;
    int rc=mutate(r,LEGACY_DARWIN_RTM_ADD);
    if(rc>0){fprintf(stderr,"Route add refused (kernel errno %d).\n",rc);return -1;}
    legacy_rp_route after;
    // The kernel may add a route but a more-specific route may mask the
    // lookup probe. A positive ACK proves creation; otherwise don't assume.
    if(rc==0)return 0;
    if(had_prior&&!get_route(ip,&after)&&same_identity(&after,r)){
        // Ambiguous write: report ownership only if prior exact lookup showed
        // no existing entry and the resulting identity matches.
        return 0;
    }
    return -1;
}
int legacy_route_remove_checked(void*ctx,const legacy_rp_route*r){
    (void)ctx;legacy_rp_route now;
    uint32_t ip=r->prefix.ip+(r->prefix.bits<32?1:0);
    if(get_route(ip,&now)||!same_identity(&now,r)){fprintf(stderr,"Not deleting unverified route identity.\n");return -1;}
    int rc=mutate(r,LEGACY_DARWIN_RTM_DELETE);return rc? -1:0;
}
int legacy_route_local_prefixes(legacy_prefix4 *out,size_t cap,size_t *count,int *global_v6){
    struct ifaddrs *all=NULL;*count=0;if(global_v6)*global_v6=0;if(getifaddrs(&all))return -1;
    int rc=0;
    for(struct ifaddrs*i=all;i;i=i->ifa_next){
        if(!i->ifa_addr||!(i->ifa_flags&IFF_UP)||!(i->ifa_flags&IFF_RUNNING)||!i->ifa_name||!strncmp(i->ifa_name,"utun",4)||(i->ifa_flags&IFF_LOOPBACK))continue;
        if(i->ifa_addr->sa_family==AF_INET6&&global_v6){
            const uint8_t*a=(const uint8_t*)&((struct sockaddr_in6*)i->ifa_addr)->sin6_addr;
            // Any globally usable IPv6 on the physical interface can bypass an IPv4-only exit.
            if((a[0]&0xe0)==0x20)*global_v6=1;
        }
        if(i->ifa_addr->sa_family!=AF_INET||!i->ifa_netmask)continue;
        uint32_t a=ntohl(((struct sockaddr_in*)i->ifa_addr)->sin_addr.s_addr),m=ntohl(((struct sockaddr_in*)i->ifa_netmask)->sin_addr.s_addr);
        int bits=maskbits(m);if(bits<=0)continue;
        legacy_prefix4 p={a&m,(uint8_t)bits};int dup=0;
        for(size_t j=0;j<*count;j++)if(out[j].ip==p.ip&&out[j].bits==p.bits)dup=1;
        if(dup)continue;if(*count==cap){rc=-1;break;}out[(*count)++]=p;
    }
    freeifaddrs(all);return rc;
}
int legacy_route_socket_bypass(int fd,legacy_rp_route*out){
    struct sockaddr_storage s;socklen_t n=sizeof(s);
    if(getpeername(fd,(struct sockaddr*)&s,&n)||s.ss_family!=AF_INET)return -1;
    uint32_t ip=ntohl(((struct sockaddr_in*)&s)->sin_addr.s_addr);
    if(get_route(ip,out))return -1;
    out->prefix.ip=ip;out->prefix.bits=32;out->kind=LEGACY_RP_BYPASS;return 0;
}
#else
int legacy_route_add_checked(void *c,const legacy_rp_route*r){(void)c;(void)r;return -1;}
int legacy_route_remove_checked(void *c,const legacy_rp_route*r){(void)c;(void)r;return -1;}
int legacy_route_lookup_ipv4(uint32_t i,legacy_rp_route*r){(void)i;(void)r;return -1;}
int legacy_route_local_prefixes(legacy_prefix4 *o,size_t c,size_t*n,int*v){(void)o;(void)c;*n=0;if(v)*v=0;return -1;}
int legacy_route_socket_bypass(int fd,legacy_rp_route*r){(void)fd;(void)r;return -1;}
#endif
