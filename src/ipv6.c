/* Resolved IPv6 grants from the authenticated Tailscale MapResponse.
   Unsupported/unresolved expressions are denied, never widened. */
#include "legacy_ipv6.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
static int integer(const cJSON *j,int min,int max,int *v){
    if(!cJSON_IsNumber(j)||j->valuedouble<min||j->valuedouble>max||j->valuedouble!=(int)j->valuedouble)return 0;
    *v=(int)j->valuedouble;return 1;
}
int legacy_ipv6_match_ip(const char*s,const uint8_t ip[16],const cJSON *old_bits){
    if(!s||!ip)return 0;
    if(!strcmp(s,"*"))return !old_bits||cJSON_IsNull(old_bits);
    char temp[128];if(strlen(s)>=sizeof(temp))return 0;strcpy(temp,s);
    char *slash=strchr(temp,'/'),*dash=strchr(temp,'-');uint8_t v[16];
    if(slash&&dash)return 0;
    if(dash){if(old_bits&&!cJSON_IsNull(old_bits))return 0;*dash=0;uint8_t last[16];
        return inet_pton(AF_INET6,temp,v)==1&&inet_pton(AF_INET6,dash+1,last)==1&&
            memcmp(v,last,16)<=0&&memcmp(v,ip,16)<=0&&memcmp(ip,last,16)<=0;}
    int bits=128;
    if(slash){if(old_bits&&!cJSON_IsNull(old_bits))return 0;*slash=0;
        if(!slash[1]||strspn(slash+1,"0123456789")!=strlen(slash+1))return 0;
        long n=strtol(slash+1,NULL,10);if(n<0||n>128)return 0;bits=(int)n;
    }else if(old_bits&&!cJSON_IsNull(old_bits)&&!integer(old_bits,0,128,&bits))return 0;
    if(inet_pton(AF_INET6,temp,v)!=1)return 0;
    if(memcmp(v,ip,(size_t)bits/8))return 0;
    return !(bits%8)||!((v[bits/8]^ip[bits/8])&(0xffu<<(8-bits%8)));
}
static int proto_matches(const cJSON*r,uint8_t proto){
    const cJSON *a=cJSON_GetObjectItemCaseSensitive(r,"IPProto");
    if(!a||cJSON_IsNull(a)||(cJSON_IsArray(a)&&!cJSON_GetArraySize(a)))return proto==58||proto==6||proto==17;
    if(!cJSON_IsArray(a))return 0;
    const cJSON *x=NULL;cJSON_ArrayForEach(x,a){int v;if(integer(x,0,255,&v)&&v==proto)return 1;}
    return 0;
}
static int rules(const cJSON *arr,const uint8_t src[16],const uint8_t dst[16],uint8_t proto,uint16_t port){
    if(!cJSON_IsArray(arr))return 0;
    const cJSON *r=NULL;cJSON_ArrayForEach(r,arr){
        if(!cJSON_IsObject(r))continue;
        const cJSON *caps=cJSON_GetObjectItemCaseSensitive(r,"CapGrant");
        if(caps&&!cJSON_IsNull(caps)&&(!cJSON_IsArray(caps)||cJSON_GetArraySize(caps)))continue;
        // Official Tailscale allows ICMP to an IP if any port is allowed.
        // TCP/UDP must match the expressly granted protocol and destination port.
        if(proto!=58&&!proto_matches(r,proto))continue;
        const cJSON *ips=cJSON_GetObjectItemCaseSensitive(r,"SrcIPs"),*bits=cJSON_GetObjectItemCaseSensitive(r,"SrcBits");
        if(!cJSON_IsArray(ips)||(bits&&!cJSON_IsNull(bits)&&!cJSON_IsArray(bits)))continue;
        const cJSON *a=NULL;unsigned i=0;int source_ok=0;cJSON_ArrayForEach(a,ips){
            const cJSON *nb=cJSON_GetArrayItem(bits,i++);
            if(legacy_ipv6_match_ip(cJSON_GetStringValue(a),src,nb)){source_ok=1;break;}}
        if(!source_ok)continue;
        const cJSON *dsts=cJSON_GetObjectItemCaseSensitive(r,"DstPorts");
        if(!cJSON_IsArray(dsts))continue;
        const cJSON *d=NULL;cJSON_ArrayForEach(d,dsts){
            if(!legacy_ipv6_match_ip(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(d,"IP")),dst,cJSON_GetObjectItemCaseSensitive(d,"Bits")))continue;
            const cJSON *ports=cJSON_GetObjectItemCaseSensitive(d,"Ports");int first,last;
            if(!integer(cJSON_GetObjectItemCaseSensitive(ports,"First"),0,65535,&first)||!integer(cJSON_GetObjectItemCaseSensitive(ports,"Last"),0,65535,&last)||first>last)continue;
            if(proto==58||(port>=first&&port<=last))return 1;
        }
    }
    return 0;
}
int legacy_ipv6_acl_allow(const cJSON *map,const uint8_t source[16],const uint8_t destination[16],uint8_t proto,uint16_t port){
    if(!map||(proto!=58&&proto!=6&&proto!=17))return 0;
    if(!source||!destination)return 0;
    const uint8_t *src=source,*dst=destination;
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

static uint16_t be16(const uint8_t *p){return ((uint16_t)p[0]<<8)|p[1];}
size_t legacy_ipv6_packet_length(const uint8_t *p,size_t n,int padding){
    if(!p||n<40||(p[0]>>4)!=6)return 0;
    size_t len=40u+be16(p+4);
    /* Reject jumbograms, fragments and extension chains (including ESP/AH). */
    if(len<=40||len>1280||len>n||(!padding&&len!=n)||n-len>15)return 0;
    for(size_t i=len;i<n;i++)if(p[i])return 0;
    switch(p[6]){
    case 6: case 17: case 58: return len;
    default: return 0;
    }
}
int legacy_ipv6_node_addr(const char *str,uint8_t a[16]){
    static const uint8_t zero[16]={0},loop[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,255,255};
    if(!str||!a||inet_pton(AF_INET6,str,a)!=1)return 0;
    return memcmp(a,zero,16)&&memcmp(a,loop,16)&&a[0]!=255&&
        !(a[0]==254&&(a[1]&0xc0)==0x80)&&memcmp(a,mapped,12);
}
int legacy_ipv6_flow_allow(LegacyIPv6FlowTable *f,const uint8_t *p,size_t len,int out,uint32_t now,const cJSON *map){
    if(!f||!legacy_ipv6_packet_length(p,len,0)||(out!=0&&out!=1))return 0;
    if(memcmp(p+8,out?f->local:f->remote,16)||memcmp(p+24,out?f->remote:f->local,16))return 0;
    const uint8_t *b=p+40;size_t n=len-40;uint8_t proto=p[6];uint16_t sp,dp,dport=0;
    int create=0,synack=0,rst=0,icmp_initiator=-1,syn=0;
    if(proto==58){
        if(n<8||b[1]||(b[0]!=128&&b[0]!=129))return 0;
        sp=be16(b+4);dp=be16(b+6);create=b[0]==128;icmp_initiator=create?out:!out;
    }else if(proto==6){
        if(n<20||(b[12]>>4)<5||(size_t)(b[12]>>4)*4>n)return 0;
        sp=be16(b);dp=be16(b+2);dport=dp;if(!sp||!dp)return 0;
        uint8_t flags=b[13];syn=(flags&0x12)==0x02;create=syn;synack=(flags&0x12)==0x12;rst=(flags&4)!=0;
        if((syn||synack)&&(flags&(1|4)))return 0;
        if(!out){uint16_t tmp=sp;sp=dp;dp=tmp;}
    }else if(proto==17){
        if(n<8||be16(b+4)!=n||!be16(b+6))return 0;
        sp=be16(b);dp=be16(b+2);dport=dp;if(!sp||!dp)return 0;create=1;
        if(!out){uint16_t tmp=sp;sp=dp;dp=tmp;}
    }else return 0;
    LegacyIPv6Flow *free_slot=NULL;
    for(unsigned i=0;i<64;i++){
        LegacyIPv6Flow *e=&f->entries[i];
        if(e->proto&&(uint32_t)(now-e->timestamp)>(e->proto==6?1800000u:e->proto==58?30000u:120000u))memset(e,0,sizeof(*e));
        if(!e->proto){if(!free_slot)free_slot=e;continue;}
        if(e->proto==proto&&e->src==sp&&e->dst==dp&&(proto!=58||e->initiator==icmp_initiator)){
            if(proto==6){
                if(syn&&out!=e->initiator)return 0;
                if(e->state==1){
                    if(out!=e->initiator&&!synack&&!rst)return 0;
                    if(out==e->initiator&&!syn&&!rst)return 0;
                    if(out!=e->initiator&&synack)e->state=2;
                }
            }
            if(proto==6&&rst)memset(e,0,sizeof(*e));else e->timestamp=now;
            return 1;
        }
    }
    if(!create||!free_slot)return 0;
    if(!out&&!legacy_ipv6_acl_allow(map,f->remote,f->local,proto,dport))return 0;
    *free_slot=(LegacyIPv6Flow){.proto=proto,.state=(uint8_t)(proto==6?1:2),.initiator=(uint8_t)out,.src=sp,.dst=dp,.timestamp=now};return 1;
}
int legacy_ipv6_utun_decode(const uint8_t *frame,size_t n,uint8_t *packet,size_t cap){
    if(!frame||!packet||n<4||frame[0]||frame[1]||frame[2]||frame[3]!=30||n-4>cap||
        !legacy_ipv6_packet_length(frame+4,n-4,0))return -1;
    memmove(packet,frame+4,n-4);return (int)n-4;
}
int legacy_ipv6_utun_encode(const uint8_t *packet,size_t n,uint8_t *frame,size_t cap){
    if(!frame||cap<4||n>cap-4||!legacy_ipv6_packet_length(packet,n,0))return -1;
    memmove(frame+4,packet,n);frame[0]=frame[1]=frame[2]=0;frame[3]=30;return (int)n+4;
}
