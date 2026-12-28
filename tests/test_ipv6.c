#include "legacy_ipv6.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

static uint8_t packet[1296], frame[1284];
static LegacyIPv6FlowTable f;
static size_t make(uint8_t proto,int out,uint8_t flags,uint16_t sp,uint16_t dp){
    size_t len=40+(proto==6?20:8);
    memset(packet,0,sizeof(packet));packet[0]=0x60;packet[5]=(uint8_t)(len-40);packet[6]=proto;packet[7]=64;
    memcpy(packet+8,out?f.local:f.remote,16);memcpy(packet+24,out?f.remote:f.local,16);
    uint8_t *b=packet+40;
    if(proto==58){b[0]=flags;b[4]=sp>>8;b[5]=sp;b[6]=dp>>8;b[7]=dp;}
    else{
        if(!out){uint16_t t=sp;sp=dp;dp=t;}
        b[0]=sp>>8;b[1]=sp;b[2]=dp>>8;b[3]=dp;
        if(proto==6){b[12]=0x50;b[13]=flags;}
        if(proto==17){b[5]=8;b[7]=1;}
    }
    return len;
}
int main(void){
    assert(legacy_ipv6_node_addr("fd7a:115c:a1e0::1",f.local));
    assert(legacy_ipv6_node_addr("fd7a:115c:a1e0::2",f.remote));
    uint8_t tmp[16];
    assert(!legacy_ipv6_node_addr("::",tmp));assert(!legacy_ipv6_node_addr("::1",tmp));
    assert(!legacy_ipv6_node_addr("::ffff:1.2.3.4",tmp));
    assert(!legacy_ipv6_node_addr("fe80::1",tmp));assert(!legacy_ipv6_node_addr("ff02::1",tmp));
    assert(legacy_ipv6_match_ip("fd7a:115c:a1e0::/48",f.local,NULL));
    assert(legacy_ipv6_match_ip("fd7a:115c:a1e0::1-fd7a:115c:a1e0::3",f.remote,NULL));
    assert(!legacy_ipv6_match_ip("fd7a:115c:a1e0::4-fd7a:115c:a1e0::3",f.remote,NULL));
    assert(!legacy_ipv6_match_ip("fd7a:115c:a1e0::1/128",f.remote,NULL));
    assert(legacy_ipv6_match_ip("fd7a:115c:a1e0::1/126",f.remote,NULL));
    assert(!legacy_ipv6_match_ip("fd7a:115c:a1e0::1/127",f.remote,NULL));
    assert(!legacy_ipv6_match_ip("fd7a:115c:a1e0::/129",f.remote,NULL));
    assert(legacy_ipv6_match_ip("*",f.remote,NULL));
    assert(!legacy_ipv6_match_ip("100.64.0.0/10",f.remote,NULL));
    cJSON *map=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"fd7a:115c:a1e0::/48\"],\"DstPorts\":[{\"IP\":\"fd7a:115c:a1e0::1\",\"Ports\":{\"First\":22,\"Last\":22}}],\"IPProto\":[6]}]}");
    assert(map&&legacy_ipv6_acl_allow(map,f.remote,f.local,6,22));
    assert(!legacy_ipv6_acl_allow(map,f.remote,f.local,6,23));
    assert(!legacy_ipv6_acl_allow(map,f.remote,f.local,17,22));
    assert(legacy_ipv6_acl_allow(map,f.remote,f.local,58,0));
    cJSON *over=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}],\"PacketFilters\":{\"*\":null}}");
    assert(over&&!legacy_ipv6_acl_allow(over,f.remote,f.local,6,22));cJSON_Delete(over);
    size_t n=make(6,0,2,22,50000);
    assert(!legacy_ipv6_flow_allow(&f,packet,n,0,1,NULL));
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,1,map));
    n=make(6,1,16,22,50000);
    assert(!legacy_ipv6_flow_allow(&f,packet,n,1,2,map));
    n=make(6,1,18,22,50000);
    assert(legacy_ipv6_flow_allow(&f,packet,n,1,2,map));
    n=make(6,0,16,22,50000);
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,3,map));
    n=make(6,0,4,22,50000);
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,4,map));
    assert(!legacy_ipv6_flow_allow(&f,packet,n,0,5,map));
    n=make(17,1,0,40000,53);
    assert(legacy_ipv6_flow_allow(&f,packet,n,1,6,NULL));
    n=make(17,0,0,40000,53);
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,7,NULL));
    assert(!legacy_ipv6_flow_allow(&f,packet,n,0,120008,NULL));
    packet[47]=0;assert(!legacy_ipv6_flow_allow(&f,packet,n,0,8,map));
    n=make(58,1,128,1,2);
    assert(legacy_ipv6_flow_allow(&f,packet,n,1,9,NULL));
    n=make(58,0,129,1,2);
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,10,NULL));
    packet[47]=3;assert(!legacy_ipv6_flow_allow(&f,packet,n,0,11,NULL));
    n=make(58,0,128,3,4);
    assert(legacy_ipv6_flow_allow(&f,packet,n,0,12,map));
    packet[8]^=1;assert(!legacy_ipv6_flow_allow(&f,packet,n,0,13,map));
    n=make(58,0,128,3,4);
    assert(legacy_ipv6_packet_length(packet,n+8,1)==n);
    assert(!legacy_ipv6_packet_length(packet,n+8,0));
    packet[n+1]=1;assert(!legacy_ipv6_packet_length(packet,n+8,1));packet[n+1]=0;
    assert(!legacy_ipv6_packet_length(packet,n-1,1));
    assert(legacy_ipv6_utun_encode(packet,n,frame,sizeof(frame))==(int)n+4);
    assert(frame[3]==30&&legacy_ipv6_utun_decode(frame,n+4,packet,sizeof(packet))==(int)n);
    frame[3]=2;assert(legacy_ipv6_utun_decode(frame,n+4,packet,sizeof(packet))<0);
    for(unsigned i=0;i<256;i++){
        packet[6]=(uint8_t)i;
        assert(!!legacy_ipv6_packet_length(packet,n,0)==(i==6||i==17||i==58));
    }
    cJSON_Delete(map);
#ifndef __APPLE__
    assert(legacy_ipv6_route_host("utun0","fd7a:115c:a1e0::2",1)<0&&errno==ENOTSUP);
#endif
    puts("IPv6 tests passed.");return 0;
}
