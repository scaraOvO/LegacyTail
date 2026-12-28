#include "legacy_tun.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void hdr(uint8_t *b,int n,int proto,int out){
    memset(b,0,n);b[0]=0x45;b[2]=n>>8;b[3]=n;b[9]=proto;
    uint8_t a[4]={100,64,1,2},c[4]={100,64,1,3};
    memcpy(b+12,out?a:c,4);memcpy(b+16,out?c:a,4);
}
static void tcp(uint8_t *p,int out,unsigned char flags){hdr(p,40,6,out);p[20]=out?0xc0:0;p[21]=out?0x01:22;p[22]=out?0:0xc0;p[23]=out?22:1;p[32]=0x50;p[33]=flags;}
int main(){
    LegacyFlowTable f={0};uint8_t a[4]={100,64,1,2},b[4]={100,64,1,3};memcpy(f.local,a,4);memcpy(f.remote,b,4);uint8_t p[64];
    tcp(p,0,2);assert(!legacy_flow_allow(&f,p,40,0,100)); // no incoming SYN
    tcp(p,1,2);assert(legacy_flow_allow(&f,p,40,1,100)); // outgoing SYN
    tcp(p,0,0x10);assert(!legacy_flow_allow(&f,p,40,0,100)); // premature ACK
    tcp(p,0,0x12);assert(legacy_flow_allow(&f,p,40,0,200)); // solicited SYNACK
    tcp(p,0,0x10);assert(legacy_flow_allow(&f,p,40,0,200)); // established reply
    p[12]=99;assert(!legacy_flow_allow(&f,p,40,0,200)); // spoof
    tcp(p,0,0x10);p[6]=0x20;assert(!legacy_flow_allow(&f,p,40,0,200)); // fragment
    hdr(p,28,1,0);p[24]=1;assert(!legacy_flow_allow(&f,p,28,0,100));
    hdr(p,28,1,1);p[20]=8;p[24]=1;assert(legacy_flow_allow(&f,p,28,1,100));
    hdr(p,28,1,0);p[24]=1;assert(legacy_flow_allow(&f,p,28,0,100));
    p[25]=4;assert(!legacy_flow_allow(&f,p,28,0,100));
    hdr(p,28,17,1);p[20]=0xca;p[21]=1;p[23]=53;p[25]=8;assert(legacy_flow_allow(&f,p,28,1,100));
    hdr(p,28,17,0);p[21]=53;p[22]=0xca;p[23]=1;p[25]=8;assert(legacy_flow_allow(&f,p,28,0,200));
    assert(!legacy_flow_allow(&f,p,28,0,120201));
    puts("Scoped TCP/UDP/ICMP reply filter PASS");return 0;
}
