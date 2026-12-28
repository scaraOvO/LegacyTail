#include "legacy_acl.h"
#include "legacy_tun.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void hdr(uint8_t *b,int n,int proto,int out){
    memset(b,0,n);b[0]=0x45;b[2]=n>>8;b[3]=n;b[9]=proto;
    uint8_t a[4]={100,64,1,2},c[4]={100,64,1,3};
    memcpy(b+12,out?a:c,4);memcpy(b+16,out?c:a,4);
}
static void tcp(uint8_t*p,int out,uint16_t lp,uint16_t rp,uint8_t flags){
    hdr(p,40,6,out);uint16_t sp=out?lp:rp,dp=out?rp:lp;p[20]=sp>>8;p[21]=sp;p[22]=dp>>8;p[23]=dp;p[32]=0x50;p[33]=flags;
}
static void udp(uint8_t*p,int out,uint16_t lp,uint16_t rp){
    hdr(p,28,17,out);uint16_t sp=out?lp:rp,dp=out?rp:lp;p[20]=sp>>8;p[21]=sp;p[22]=dp>>8;p[23]=dp;p[25]=8;
}
int main(void){
    cJSON*map=cJSON_Parse("{\"PacketFilters\":{\"base\":[{\"SrcIPs\":[\"100.64.1.3-100.64.1.9\"],\"DstPorts\":[{\"IP\":\"100.64.1.2/32\",\"Ports\":{\"First\":22,\"Last\":22}}],\"IPProto\":[6]},{\"SrcIPs\":[\"100.64.0.0/10\"],\"DstPorts\":[{\"IP\":\"100.64.1.2\",\"Ports\":{\"First\":53,\"Last\":53}}],\"IPProto\":[17]}]}}");
    uint8_t l[4]={100,64,1,2},r[4]={100,64,1,3},other[4]={100,64,1,1};
    assert(legacy_acl_allow(map,r,l,6,22));assert(!legacy_acl_allow(map,r,l,6,23));assert(!legacy_acl_allow(map,other,l,6,22));
    assert(legacy_acl_allow(map,r,l,17,53));assert(!legacy_acl_allow(map,r,l,6,53));assert(legacy_acl_allow(map,r,l,1,0));
    LegacyFlowTable f={0};memcpy(f.local,l,4);memcpy(f.remote,r,4);uint8_t p[64];
    tcp(p,0,22,49152,2);assert(legacy_flow_allow_acl(&f,p,40,0,100,map));
    tcp(p,1,22,49152,0x12);assert(legacy_flow_allow_acl(&f,p,40,1,105,map));
    tcp(p,0,22,49152,0x10);assert(legacy_flow_allow_acl(&f,p,40,0,108,map));
    tcp(p,0,23,49152,2);assert(!legacy_flow_allow_acl(&f,p,40,0,110,map));
    tcp(p,0,22,49153,0x10);assert(!legacy_flow_allow_acl(&f,p,40,0,110,map));
    udp(p,0,53,49154);assert(legacy_flow_allow_acl(&f,p,28,0,110,map));
    udp(p,1,53,49154);assert(legacy_flow_allow_acl(&f,p,28,1,110,map));
    udp(p,0,54,49154);assert(!legacy_flow_allow_acl(&f,p,28,0,110,map));
    hdr(p,28,1,0);p[20]=8;p[24]=1;assert(legacy_flow_allow_acl(&f,p,28,0,110,map));
    hdr(p,28,1,1);p[24]=1;assert(legacy_flow_allow_acl(&f,p,28,1,110,map));
    p[25]=2;assert(!legacy_flow_allow_acl(&f,p,28,1,110,map));
    cJSON_Delete(map);
    map=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}],\"PacketFilters\":{\"*\":null,\"base\":[]}}");
    assert(!legacy_acl_allow(map,r,l,6,22));cJSON_Delete(map);
    map=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"cap:unsupported\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":0,\"Last\":65535}}]}]}");
    assert(!legacy_acl_allow(map,r,l,6,22));cJSON_Delete(map);
    puts("Inbound ACL TCP/SSH, UDP, ICMP, port denial, unknown capability denial, named-filter clear PASS");
}
