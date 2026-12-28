#include "legacy_tun.h"
#include "legacy_acl.h"
#include <string.h>
static uint16_t be16(const uint8_t *p){return ((uint16_t)p[0]<<8)|p[1];}
int legacy_flow_allow_acl(LegacyFlowTable *f,const uint8_t *p,size_t len,int out,uint32_t now,const cJSON *map){
    if(len<20||len>1280||(p[0]>>4)!=4)return 0;
    size_t ihl=(p[0]&15)*4,total=be16(p+2);
    if(ihl<20||ihl>len||total!=len||(be16(p+6)&0x3fff))return 0;
    if(memcmp(p+12,out?f->local:f->remote,4)||memcmp(p+16,out?f->remote:f->local,4))return 0;
    const uint8_t *b=p+ihl;size_t n=len-ihl;uint8_t proto=p[9];uint16_t sp,dp,dport=0;
    int create=0,synack=0,rst=0,icmp_initiator=-1,syn=0;
    if(proto==1){
        if(n<8||b[1]||(b[0]!=8&&b[0]!=0))return 0;
        sp=be16(b+4);dp=be16(b+6);create=b[0]==8;icmp_initiator=create?out:!out;
    }else if(proto==6){
        if(n<20||(b[12]>>4)<5||(size_t)(b[12]>>4)*4>n)return 0;
        sp=be16(b);dp=be16(b+2);dport=dp;if(!sp||!dp)return 0;
        uint8_t flags=b[13];syn=(flags&0x12)==0x02;create=syn;synack=(flags&0x12)==0x12;rst=(flags&4)!=0;
        if(syn&&(flags&(1|4)))return 0;
        if(!out){uint16_t tmp=sp;sp=dp;dp=tmp;}
    }else if(proto==17){
        if(n<8||be16(b+4)!=n)return 0;
        sp=be16(b);dp=be16(b+2);dport=dp;if(!sp||!dp)return 0;create=1;
        if(!out){uint16_t tmp=sp;sp=dp;dp=tmp;}
    }else return 0;
    LegacyFlow *free_slot=NULL;
    for(unsigned i=0;i<64;i++){
        LegacyFlow *e=&f->entries[i];
        if(e->proto&&(uint32_t)(now-e->timestamp)>(e->proto==6?1800000u:e->proto==1?30000u:120000u))memset(e,0,sizeof(*e));
        if(!e->proto){if(!free_slot)free_slot=e;continue;}
        if(e->proto==proto&&e->src==sp&&e->dst==dp&&!memcmp(e->remote,f->remote,4)&&(proto!=1||e->initiator==icmp_initiator)){
            if(proto==6){
                // New reverse SYN is not a solicited reply. Opposite side must
                // first send SYNACK or RST; kernel checks TCP sequence numbers.
                if(syn&&out!=e->initiator)return 0;
                if(out!=e->initiator&&e->state==1&&!synack&&!rst)return 0;
                if(out!=e->initiator&&synack)e->state=2;
            }
            if(proto==6&&rst)memset(e,0,sizeof(*e));else e->timestamp=now;
            return 1;
        }
    }
    if(!create||!free_slot)return 0;
    if(!out&&!legacy_acl_allow(map,f->remote,f->local,proto,dport))return 0;
    *free_slot=(LegacyFlow){.proto=proto,.state=(uint8_t)(proto==6?1:2),.initiator=(uint8_t)out,.src=sp,.dst=dp,.timestamp=now};memcpy(free_slot->remote,f->remote,4);return 1;
}
int legacy_flow_allow(LegacyFlowTable *f,const uint8_t *p,size_t len,int out,uint32_t now){
    return legacy_flow_allow_acl(f,p,len,out,now,NULL);
}
