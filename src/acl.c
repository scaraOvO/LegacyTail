/* Resolved IPv4 grants from the authenticated Tailscale MapResponse.
   Unsupported/unresolved expressions are denied, never widened. */
#include "legacy_acl.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
static uint32_t val4(const uint8_t a[4]){return ((uint32_t)a[0]<<24)|((uint32_t)a[1]<<16)|((uint32_t)a[2]<<8)|a[3];}
static int ipv4(const char*s,uint32_t *v){
    struct in_addr a;if(!s||inet_pton(AF_INET,s,&a)!=1)return 0;*v=ntohl(a.s_addr);return 1;
}
static int integer(const cJSON *j,int min,int max,int *v){
    if(!cJSON_IsNumber(j)||j->valuedouble<min||j->valuedouble>max||j->valuedouble!=(int)j->valuedouble)return 0;
    *v=(int)j->valuedouble;return 1;
}
static int match_ip(const char*s,uint32_t ip,const cJSON *old_bits){
    if(!s)return 0;if(!strcmp(s,"*"))return 1;
    char temp[64];if(strlen(s)>=sizeof(temp))return 0;strcpy(temp,s);
    char *slash=strchr(temp,'/'),*dash=strchr(temp,'-');uint32_t v;
    if(slash&&dash)return 0;
    if(dash){if(old_bits&&!cJSON_IsNull(old_bits))return 0;*dash=0;uint32_t last;
        return ipv4(temp,&v)&&ipv4(dash+1,&last)&&v<=last&&v<=ip&&ip<=last;}
    int bits=32;
    if(slash){if(old_bits&&!cJSON_IsNull(old_bits))return 0;*slash=0;
        if(!slash[1]||strspn(slash+1,"0123456789")!=strlen(slash+1))return 0;
        long n=strtol(slash+1,NULL,10);if(n<0||n>32)return 0;bits=(int)n;
    }else if(old_bits&&!cJSON_IsNull(old_bits)&&!integer(old_bits,0,32,&bits))return 0;
    if(!ipv4(temp,&v))return 0;uint32_t mask=bits?0xffffffffu<<(32-bits):0;return (v&mask)==(ip&mask);
}
static int proto_matches(const cJSON*r,uint8_t proto){
    const cJSON *a=cJSON_GetObjectItemCaseSensitive(r,"IPProto");
    if(!a||cJSON_IsNull(a)||(cJSON_IsArray(a)&&!cJSON_GetArraySize(a)))return proto==1||proto==6||proto==17;
    if(!cJSON_IsArray(a))return 0;
    const cJSON *x=NULL;cJSON_ArrayForEach(x,a){int v;if(integer(x,0,255,&v)&&v==proto)return 1;}
    return 0;
}
static int rules(const cJSON *arr,uint32_t src,uint32_t dst,uint8_t proto,uint16_t port){
    if(!cJSON_IsArray(arr))return 0;
    const cJSON *r=NULL;cJSON_ArrayForEach(r,arr){
        if(!cJSON_IsObject(r))continue;
        const cJSON *caps=cJSON_GetObjectItemCaseSensitive(r,"CapGrant");
        if(caps&&!cJSON_IsNull(caps)&&(!cJSON_IsArray(caps)||cJSON_GetArraySize(caps)))continue;
        // Official Tailscale allows ICMP to an IP if any port is allowed.
        // TCP/UDP must match the expressly granted protocol and destination port.
        if(proto!=1&&!proto_matches(r,proto))continue;
        const cJSON *ips=cJSON_GetObjectItemCaseSensitive(r,"SrcIPs"),*bits=cJSON_GetObjectItemCaseSensitive(r,"SrcBits");
        if(!cJSON_IsArray(ips)||(bits&&!cJSON_IsNull(bits)&&!cJSON_IsArray(bits)))continue;
        const cJSON *a=NULL;unsigned i=0;int source_ok=0;cJSON_ArrayForEach(a,ips){
            const cJSON *nb=cJSON_GetArrayItem(bits,i++);
            if(match_ip(cJSON_GetStringValue(a),src,nb)){source_ok=1;break;}}
        if(!source_ok)continue;
        const cJSON *dsts=cJSON_GetObjectItemCaseSensitive(r,"DstPorts");
        if(!cJSON_IsArray(dsts))continue;
        const cJSON *d=NULL;cJSON_ArrayForEach(d,dsts){
            if(!match_ip(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(d,"IP")),dst,cJSON_GetObjectItemCaseSensitive(d,"Bits")))continue;
            const cJSON *ports=cJSON_GetObjectItemCaseSensitive(d,"Ports");int first,last;
            if(!integer(cJSON_GetObjectItemCaseSensitive(ports,"First"),0,65535,&first)||!integer(cJSON_GetObjectItemCaseSensitive(ports,"Last"),0,65535,&last)||first>last)continue;
            if(proto==1||(port>=first&&port<=last))return 1;
        }
    }
    return 0;
}
int legacy_acl_allow(const cJSON *map,const uint8_t source[4],const uint8_t destination[4],uint8_t proto,uint16_t port){
    if(!map||(proto!=1&&proto!=6&&proto!=17))return 0;
    uint32_t src=val4(source),dst=val4(destination);
    const cJSON *named=cJSON_GetObjectItemCaseSensitive(map,"PacketFilters");
    const cJSON *base=cJSON_GetObjectItemCaseSensitive(map,"PacketFilter");
    if(named&&!cJSON_IsNull(named)&&!cJSON_IsObject(named))return 0;
    if(cJSON_IsObject(named)){
        // PacketFilter is the implicit "base"; named patches override it.
        const cJSON *clear=cJSON_GetObjectItemCaseSensitive(named,"*");
        if(clear&&!cJSON_IsNull(clear))return 0;
        if(clear&&cJSON_IsNull(clear))base=NULL;
        const cJSON *override=cJSON_GetObjectItemCaseSensitive(named,"base");
        if(override)base=override;
        const cJSON *n=NULL;cJSON_ArrayForEach(n,named){
            if(!n->string||!strcmp(n->string,"*")||!strcmp(n->string,"base"))continue;
            if(rules(n,src,dst,proto,port))return 1;
        }
    }
    return rules(base,src,dst,proto,port);
}
