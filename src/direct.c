#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "legacy_direct.h"
#include "esp_random.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
static unsigned be16(const uint8_t *b){return ((unsigned)b[0]<<8)|b[1];}
int legacy_endpoint_valid(const struct sockaddr_in *a){
    uint32_t v=ntohl(a->sin_addr.s_addr);
    return a->sin_family==AF_INET&&a->sin_port&&v!=0&&(v>>24)!=0&&(v>>24)!=127&&(v>>16)!=0xa9fe&&(v&0xffc00000)!=0x64400000&&v<0xe0000000;
}
int legacy_endpoint_equal(const struct sockaddr_in *a,const struct sockaddr_in *b){return a->sin_family==b->sin_family&&a->sin_port==b->sin_port&&a->sin_addr.s_addr==b->sin_addr.s_addr;}
int legacy_endpoint_add(LegacyEndpoints *e,const struct sockaddr_in *a){if(!legacy_endpoint_valid(a))return -1;for(unsigned i=0;i<e->count;i++)if(legacy_endpoint_equal(a,&e->addr[i]))return (int)i;if(e->count>=LEGACY_ENDPOINTS)return -1;e->addr[e->count]=*a;return (int)e->count++;}
int legacy_endpoint_parse(const char *s,struct sockaddr_in *a){
    if(!s)return -1;const char *c=strchr(s,':');char ip[16];if(!c||c-s<=0||c-s>=16)return -1;
    memcpy(ip,s,c-s);ip[c-s]=0;char *end;long p=strtol(c+1,&end,10);if(*end||p<=0||p>65535)return -1;
    memset(a,0,sizeof(*a));a->sin_family=AF_INET;
#ifdef __APPLE__
    a->sin_len=sizeof(*a);
#endif
    a->sin_port=htons((uint16_t)p);return inet_pton(AF_INET,ip,&a->sin_addr)==1&&legacy_endpoint_valid(a)?0:-1;
}
void legacy_endpoint_encode(uint8_t data[18],const struct sockaddr_in *a){memset(data,0,18);data[10]=data[11]=0xff;memcpy(data+12,&a->sin_addr,4);memcpy(data+16,&a->sin_port,2);}
int legacy_endpoint_wire(const uint8_t data[18],struct sockaddr_in *a){
    static const uint8_t prefix[12]={0,0,0,0,0,0,0,0,0,0,255,255};if(memcmp(data,prefix,12))return -1;
    memset(a,0,sizeof(*a));a->sin_family=AF_INET;
#ifdef __APPLE__
    a->sin_len=sizeof(*a);
#endif
    memcpy(&a->sin_addr,data+12,4);memcpy(&a->sin_port,data+16,2);return legacy_endpoint_valid(a)?0:-1;
}
int legacy_stun_response(const uint8_t *b,size_t n,const uint8_t tx[12],struct sockaddr_in *out){
    static const uint8_t cookie[4]={0x21,0x12,0xa4,0x42};
    if(n<20||be16(b)!=0x101||memcmp(b+4,cookie,4)||memcmp(b+8,tx,12)||be16(b+2)!=n-20||((n-20)&3))return -1;
    for(size_t i=20;i+4<=n;){unsigned type=be16(b+i),len=be16(b+i+2);i+=4;size_t pad=(len+3u)&~3u;if(pad>n-i)return -1;
        if(type==0x20&&len==8&&b[i]==0&&b[i+1]==1){uint8_t ep[18]={0};ep[10]=ep[11]=0xff;ep[16]=b[i+2]^cookie[0];ep[17]=b[i+3]^cookie[1];for(unsigned j=0;j<4;j++)ep[12+j]=b[i+4+j]^cookie[j];return legacy_endpoint_wire(ep,out);}i+=pad;}
    return -1;
}
int legacy_direct_open(void){int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return -1;
    struct sockaddr_in a;memset(&a,0,sizeof(a));a.sin_family=AF_INET;
#ifdef __APPLE__
    a.sin_len=sizeof(a);
#endif
    if(fd>=FD_SETSIZE||bind(fd,(struct sockaddr*)&a,sizeof(a))||fcntl(fd,F_SETFL,O_NONBLOCK)<0){close(fd);return -1;}return fd;
}
void legacy_discovery_start(int fd,LegacyEndpoints *out,LegacyDiscovery *state){
    memset(out,0,sizeof(*out));memset(state->pending,0,sizeof(state->pending));
    struct sockaddr_in bound;socklen_t z=sizeof(bound);if(getsockname(fd,(struct sockaddr*)&bound,&z))return;
    for(unsigned i=0;i<state->count;i++){
        uint8_t req[20]={0,1,0,0,0x21,0x12,0xa4,0x42};esp_fill_random(req+8,12);memcpy(state->tx[i],req+8,12);
        if(sendto(fd,req,sizeof(req),0,(struct sockaddr*)&state->server[i],sizeof(state->server[i]))==(ssize_t)sizeof(req))state->pending[i]=1;
    }
    struct ifaddrs *ifa=NULL;if(getifaddrs(&ifa))return;
    for(struct ifaddrs *p=ifa;p&&out->count<LEGACY_ENDPOINTS-state->count;p=p->ifa_next)if(p->ifa_addr&&p->ifa_addr->sa_family==AF_INET){struct sockaddr_in a=*(struct sockaddr_in*)p->ifa_addr;a.sin_port=bound.sin_port;legacy_endpoint_add(out,&a);}
    freeifaddrs(ifa);
}
int legacy_discovery_receive(LegacyEndpoints*out,LegacyDiscovery*state,const struct sockaddr_in *from,const uint8_t *packet,size_t n){
    if(n<20||packet[0]!=1||packet[1]!=1||memcmp(packet+4,"\x21\x12\xa4\x42",4))return 0;
    for(unsigned i=0;i<state->count;i++)if(state->pending[i]&&legacy_endpoint_equal(from,&state->server[i])){
        struct sockaddr_in mapped;if(!legacy_stun_response(packet,n,state->tx[i],&mapped)){legacy_endpoint_add(out,&mapped);state->pending[i]=0;break;}
    }return 1;
}
void legacy_direct_discover(int fd,const cJSON *map,LegacyEndpoints *out,LegacyDiscovery *state){
    const cJSON *reg=NULL,*node=NULL;unsigned tried=0;
    cJSON_ArrayForEach(reg,cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(map,"DERPMap"),"Regions")){
        cJSON_ArrayForEach(node,cJSON_GetObjectItemCaseSensitive(reg,"Nodes")){
            int port=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(node,"STUNPort"));if(port<0||port>65535)continue;if(!port)port=3478;
            const char *host=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node,"IPv4"));if(host&&!strcmp(host,"none"))continue;if(!host||!*host)host=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(node,"HostName"));if(!host||!*host)continue;
            struct addrinfo hints={0},*ai=NULL;hints.ai_family=AF_INET;hints.ai_socktype=SOCK_DGRAM;char service[8];snprintf(service,sizeof(service),"%d",port);
            if(++tried>3)break;if(getaddrinfo(host,service,&hints,&ai))continue;
            struct sockaddr_in remote=*(struct sockaddr_in*)ai->ai_addr;freeaddrinfo(ai);
            if(!legacy_endpoint_valid(&remote))continue;
            state->server[state->count++]=remote;
            if(state->count>=3)break;
        }if(tried>=3||state->count>=3)break;
    }
    legacy_discovery_start(fd,out,state);
    for(unsigned i=0;i<state->count;i++){
        fd_set f;FD_ZERO(&f);FD_SET(fd,&f);struct timeval t={0,350000};
        if(select(fd+1,&f,NULL,NULL,&t)>0){uint8_t b[512];struct sockaddr_in from;socklen_t z=sizeof(from);ssize_t n=recvfrom(fd,b,sizeof(b),0,(struct sockaddr*)&from,&z);if(n>0)legacy_discovery_receive(out,state,&from,b,n);}
    }
    memset(state->pending,0,sizeof(state->pending));
}
