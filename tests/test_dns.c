#define _POSIX_C_SOURCE 200809L
#include "legacy_dns.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <arpa/inet.h>
static const char *maptext=
"{\"Domain\":\"not-the-dns-suffix.com\",\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"example.ts.net\"],"
"\"Resolvers\":[{\"Addr\":\"8.8.8.8\"}],\"ExtraRecords\":["
"{\"Name\":\"admin.example.ts.net.\",\"Value\":\"100.100.1.17\"},"
"{\"Name\":\"admin.example.ts.net\",\"Type\":\"AAAA\",\"Value\":\"fd7a:115c:a1e0::11\"},"
"{\"Name\":\"outside.not-example.ts.net\",\"Value\":\"127.0.0.1\"},"
"{\"Name\":\"admin.example.ts.net\",\"Type\":\"TXT\",\"Value\":\"bad\"}]},"
"\"Node\":{\"Name\":\"iphone.example.ts.net.\",\"Addresses\":[\"100.64.1.2/32\",\"fd7a:115c:a1e0::2/128\"]},"
"\"Peers\":["
"{\"Name\":\"Server.Example.Ts.Net.\",\"Addresses\":[\"100.64.2.3/32\",\"fd7a:115c:a1e0::3/128\",\"100.64.2.3/32\",\"192.168.0.1/32\",\"100.64.0.0/16\"]},"
"{\"Name\":\"evil.not-example.ts.net.\",\"Addresses\":[\"100.64.2.4/32\"]},"
"{\"Name\":\"expired.example.ts.net.\",\"Addresses\":[\"100.64.2.5/32\"],\"Expired\":true}]}";
static uint16_t read16(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static size_t question(uint8_t *q,const char *name,unsigned type){
    memset(q,0,512);q[0]=0x59;q[1]=0x80;q[2]=1;q[5]=1;
    size_t n=12;const char *p=name;
    while(*p){
        const char *dot=strchr(p,'.');size_t len=dot?(size_t)(dot-p):strlen(p);
        q[n++]=(uint8_t)len;memcpy(q+n,p,len);n+=len;if(!dot)break;p=dot+1;
    }
    q[n++]=0;q[n++]=(uint8_t)(type>>8);q[n++]=(uint8_t)type;q[n++]=0;q[n++]=1;return n;
}
static void lookup(LegacyDNS *dns,const char *name,unsigned type,unsigned rcode,unsigned count,const char *expected){
    uint8_t q[512],r[512],ip[16];
    size_t qlen=question(q,name,type),n=legacy_dns_answer(dns,q,qlen,r,sizeof(r));
    assert(n>=qlen);assert(read16(r)==0x5980);assert(read16(r+2)&0x8000);
    assert(!(read16(r+2)&0x80));assert((r[3]&15)==rcode);assert(read16(r+6)==count);
    assert(!memcmp(q+12,r+12,qlen-12));
    if(expected){
        assert(read16(r+qlen)==0xc00c);assert(read16(r+qlen+2)==type);
        assert(!memcmp(r+qlen+6,"\0\0\0\0",4));
        if(type==1||type==28){assert(inet_pton(type==1?AF_INET:AF_INET6,expected,ip)==1);
            assert(!memcmp(r+qlen+12,ip,type==1?4:16));}
        else{uint8_t ref[512];size_t m=question(ref,expected,1);assert(read16(r+qlen+10)==m-16);assert(!memcmp(r+qlen+12,ref+12,m-16));}
    }
}
int main(void){
    cJSON *map=cJSON_Parse(maptext);assert(map);
    LegacyDNS *dns=legacy_dns_from_map(map);assert(dns);
    assert(!strcmp(legacy_dns_suffix(dns),"example.ts.net"));
    lookup(dns,"SERVER.Example.ts.net.",1,0,1,"100.64.2.3");
    lookup(dns,"server.example.ts.net",28,0,1,"fd7a:115c:a1e0::3");
    lookup(dns,"iphone.example.ts.net",1,0,1,"100.64.1.2");
    lookup(dns,"admin.example.ts.net",1,0,1,"100.100.1.17");
    lookup(dns,"admin.example.ts.net",28,0,1,"fd7a:115c:a1e0::11");
    lookup(dns,"server.example.ts.net",16,0,0,NULL);
    lookup(dns,"missing.example.ts.net",1,3,0,NULL);
    lookup(dns,"expired.example.ts.net",1,3,0,NULL);
    lookup(dns,"outside.not-example.ts.net",1,5,0,NULL);
    lookup(dns,"www.example.com",1,5,0,NULL);
    lookup(dns,"3.2.64.100.in-addr.arpa",12,0,1,"server.example.ts.net");
    lookup(dns,"3.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",12,0,1,"server.example.ts.net");
    lookup(dns,"17.1.100.100.in-addr.arpa",12,5,0,NULL);
    uint8_t q[512],r[512];size_t n=question(q,"server.example.ts.net",1);
    assert(legacy_dns_answer(dns,q,8,r,sizeof(r))==0);
    assert(legacy_dns_answer(dns,q,n-1,r,sizeof(r))==12&&(r[3]&15)==1);
    q[12]=0xc0;assert(legacy_dns_answer(dns,q,n,r,sizeof(r))==12&&(r[3]&15)==1);
    n=question(q,"server.example.ts.net",1);q[5]=2;
    assert(legacy_dns_answer(dns,q,n,r,sizeof(r))==12&&(r[3]&15)==1);
    n=question(q,"server.example.ts.net",1);q[13]=0;
    assert(legacy_dns_answer(dns,q,n,r,sizeof(r))==12&&(r[3]&15)==1);
    n=question(q,"server.example.ts.net",1);
    assert(legacy_dns_answer(dns,q,n,r,n)==n&&(r[2]&2));
    /* Exercise bounded parser against many irregular datagrams. */
    srand(5);
    for(unsigned k=0;k<20000;k++){
        size_t len=(unsigned)rand()%sizeof(q);
        for(size_t i=0;i<len;i++)q[i]=(uint8_t)rand();
        if(len>12){q[2]=q[3]=q[4]=q[6]=q[7]=q[8]=q[9]=0;q[5]=1;}
        assert(legacy_dns_answer(dns,q,len,r,sizeof(r))<=512);
    }
    legacy_dns_stop(dns);
    /* Actual local UDP exchange and CLI parsing. */
    dns=legacy_dns_start(map,0);assert(dns&&legacy_dns_port(dns));
    pid_t pid=fork();assert(pid>=0);
    if(!pid){int rc=legacy_dns_query_cli(legacy_dns_port(dns),"server.example.ts.net","A");fflush(stdout);_exit(rc?1:0);}
    fd_set f;FD_ZERO(&f);FD_SET(legacy_dns_fd(dns),&f);struct timeval tv={2,0};
    assert(select(legacy_dns_fd(dns)+1,&f,NULL,NULL,&tv)==1);
    legacy_dns_handle(dns);
    int status;assert(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&!WEXITSTATUS(status));
    legacy_dns_stop(dns);
    cJSON *cfg=cJSON_GetObjectItemCaseSensitive(map,"DNSConfig");
    cJSON_ReplaceItemInObjectCaseSensitive(cfg,"Domains",cJSON_CreateArray());
    assert(!legacy_dns_from_map(map));
    cJSON *routes=cJSON_CreateObject();cJSON_AddItemToObject(routes,"example.ts.net.",cJSON_CreateArray());
    cJSON_AddItemToObject(cfg,"Routes",routes);
    dns=legacy_dns_from_map(map);assert(dns);legacy_dns_stop(dns);
    cJSON_ReplaceItemInObjectCaseSensitive(cfg,"Proxied",cJSON_CreateFalse());
    assert(!legacy_dns_from_map(map));cJSON_Delete(map);
    puts("MagicDNS wire, scope, map trust guards, UDP, CLI tests passed.");return 0;
}
