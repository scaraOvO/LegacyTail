#define _POSIX_C_SOURCE 200809L
#include "legacy_dns.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <dlfcn.h>
#endif

#define DNS_LIMIT 512
#define MAX_RECORDS 2048
#define MAX_NAME 253
#define DNS_A 1
#define DNS_PTR 12
#define DNS_AAAA 28
#define DNS_IN 1

typedef struct {
    char name[MAX_NAME+1];
    uint8_t address[16];
    uint16_t type;
    uint8_t reverse; /* PTR only for actual node addresses */
} Record;
struct LegacyDNS {
    int fd;
    unsigned port, count;
    char suffix[MAX_NAME+1];
    Record *records;
#ifdef __APPLE__
    SCDynamicStoreRef store;
    CFStringRef key;
    void *sc_lib;
    Boolean (*sc_remove)(SCDynamicStoreRef,CFStringRef);
#endif
};
static uint16_t read16(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static void put16(uint8_t *p,unsigned v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
/* LDH labels only. No wildcard/control, IDN must already be punycoded.
 * Keep the canonical name without the trailing dot. */
static int canonical(const char *src,char out[MAX_NAME+1]){
    size_t n=src?strnlen(src,MAX_NAME+2):0,l=0;
    if(!n||n>MAX_NAME+1)return -1;
    if(src[n-1]=='.')n--;
    if(!n||n>MAX_NAME)return -1;
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)src[i];
        if(c=='.'){
            if(!l||src[i-1]=='-')return -1;
            l=0;
        }else{
            if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))return -1;
            if(!l&&c=='-')return -1;
            if(++l>63)return -1;
        }
        out[i]=(char)((c>='A'&&c<='Z')?c+('a'-'A'):c);
    }
    if(!l||src[n-1]=='-')return -1;
    out[n]=0;return 0;
}
static int in_domain(const char *name,const char *suffix){
    size_t n=strlen(name),s=strlen(suffix);
    return n==s?!strcmp(name,suffix):n>s&&name[n-s-1]=='.'&&!strcmp(name+n-s,suffix);
}
static const char *getstr(const cJSON *x,const char *key){
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(x,key));
}
static int add_record(LegacyDNS *dns,const char *name,const uint8_t *ip,unsigned type,int reverse){
    size_t bytes=type==DNS_A?4:16;
    for(unsigned i=0;i<dns->count;i++){
        Record *r=&dns->records[i];
        if(r->type==type&&!strcmp(r->name,name)&&!memcmp(r->address,ip,bytes)){r->reverse|=reverse;return 0;}
    }
    if(dns->count>=MAX_RECORDS)return -1;
    Record *r=&dns->records[dns->count++];
    strcpy(r->name,name);memcpy(r->address,ip,bytes);
    r->type=(uint16_t)type;r->reverse=(uint8_t)reverse;return 0;
}
static int node_ip(const char *cidr,uint8_t out[16]){
    char ip[INET6_ADDRSTRLEN];
    const char *slash=cidr?strchr(cidr,'/'):NULL;
    if(!slash||slash-cidr>=(ptrdiff_t)sizeof(ip))return 0;
    memcpy(ip,cidr,(size_t)(slash-cidr));ip[slash-cidr]=0;
    if(!strcmp(slash,"/32")&&inet_pton(AF_INET,ip,out)==1&&out[0]==100&&(out[1]&0xc0)==0x40)return DNS_A;
    if(!strcmp(slash,"/128")&&inet_pton(AF_INET6,ip,out)==1&&!memcmp(out,"\xfd\x7a\x11\x5c\xa1\xe0",6))return DNS_AAAA;
    return 0;
}
static int load_node(LegacyDNS *dns,const cJSON *node){
    char name[MAX_NAME+1];
    if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node,"Expired"))||
       canonical(getstr(node,"Name"),name)||!in_domain(name,dns->suffix)||!strcmp(name,dns->suffix))return 0;
    const cJSON *a=NULL;
    cJSON_ArrayForEach(a,cJSON_GetObjectItemCaseSensitive(node,"Addresses")){
        uint8_t addr[16];int type=node_ip(cJSON_GetStringValue(a),addr);
        if(type&&add_record(dns,name,addr,type,1))return -1;
    }
    return 0;
}
LegacyDNS *legacy_dns_from_map(const cJSON *map){
    const cJSON *cfg=cJSON_GetObjectItemCaseSensitive(map,"DNSConfig");
    const cJSON *node=cJSON_GetObjectItemCaseSensitive(map,"Node");
    const cJSON *tka=cJSON_GetObjectItemCaseSensitive(map,"TKAInfo");
    char host[MAX_NAME+1];
    /* The map's Domain field is the login/network identifier, NOT MagicDNS.
     * A Node.Name contains the FQDN; use its suffix only when Proxied is true. */
    if((tka&&!cJSON_IsNull(tka))||!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cfg,"Proxied"))||
       canonical(getstr(node,"Name"),host))return NULL;
    const char *suffix=strchr(host,'.');
    /* Refuse single-label/default scopes. Built-in and Headscale tails use a
     * multi-label privately assigned DNS suffix. Never claim .local. */
    if(!suffix||!strchr(++suffix,'.')||in_domain(suffix,"local")||in_domain(suffix,"arpa"))return NULL;
    /* Require explicit corroboration from the authenticated DNS config:
     * the default MagicDNS search domain or a local resolver route. Avoid
     * accidentally publishing a shared/public suffix inferred from a name. */
    const cJSON *v=NULL;
    int confirmed=0;
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(cfg,"Domains")){
        char normalized[MAX_NAME+1];
        if(!canonical(cJSON_GetStringValue(v),normalized)&&!strcmp(suffix,normalized))confirmed=1;
    }
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(cfg,"Routes")){
        char normalized[MAX_NAME+1];
        if(canonical(v->string,normalized)||strcmp(suffix,normalized))continue;
        if(cJSON_IsNull(v)||(cJSON_IsArray(v)&&!cJSON_GetArraySize(v)))confirmed=1;
        else return NULL; /* explicit non-local resolver route; don't replace it */
    }
    if(!confirmed)return NULL;
    LegacyDNS *dns=calloc(1,sizeof(*dns));if(!dns)return NULL;
    dns->fd=-1;
    dns->records=calloc(MAX_RECORDS,sizeof(*dns->records));
    if(!dns->records){free(dns);return NULL;}
    strcpy(dns->suffix,suffix);
    if(load_node(dns,node))goto fail;
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(map,"Peers")){if(load_node(dns,v))goto fail;}
    /* PeersChanged is normally folded into Peers by the control-plane cache;
     * accept the initial full-map representation used by LegacyTail too. */
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(map,"PeersChanged")){if(load_node(dns,v))goto fail;}
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(cfg,"ExtraRecords")){
        char name[MAX_NAME+1];uint8_t ip[16];const char *type=getstr(v,"Type"),*value=getstr(v,"Value");int kind=0;
        if(canonical(getstr(v,"Name"),name)||!in_domain(name,dns->suffix)||!value)continue;
        if((!type||!*type||!strcmp(type,"A"))&&inet_pton(AF_INET,value,ip)==1)kind=DNS_A;
        else if((!type||!*type||!strcmp(type,"AAAA"))&&inet_pton(AF_INET6,value,ip)==1)kind=DNS_AAAA;
        if(kind&&add_record(dns,name,ip,kind,0))goto fail;
    }
    if(!dns->count)goto fail;
    return dns;
fail:legacy_dns_stop(dns);return NULL;
}
static size_t encode_name(uint8_t *out,size_t cap,const char *name){
    size_t pos=0;const char *p=name;
    while(*p){
        const char *dot=strchr(p,'.');size_t len=dot?(size_t)(dot-p):strlen(p);
        if(!len||len>63||pos+len+2>cap)return 0;
        out[pos++]=(uint8_t)len;memcpy(out+pos,p,len);pos+=len;
        if(!dot)break;
        p=dot+1;
    }
    if(pos>=cap)return 0;
    out[pos++]=0;return pos;
}
/* Query questions need not use compression (one question, no prior names).
 * Reject it here to avoid loops and ambiguous offsets. */
static size_t parse_question(const uint8_t *q,size_t n,char name[MAX_NAME+1]){
    size_t p=12,k=0;
    while(p<n){
        unsigned len=q[p++];
        if(!len){
            if(!k||p+4>n)return 0;
            name[k]=0;char canonical_name[MAX_NAME+1];
            if(canonical(name,canonical_name))return 0;
            strcpy(name,canonical_name);return p;
        }
        if(len>63||p+len>n||k+len+(k?1:0)>MAX_NAME)return 0;
        if(k)name[k++]='.';
        /* Reject embedded NUL/dot bytes within labels before canonicalization. */
        for(unsigned i=0;i<len;i++)if(!q[p+i]||q[p+i]=='.')return 0;
        memcpy(name+k,q+p,len);k+=len;p+=len;
    }
    return 0;
}
static void reverse_name(const Record *r,char out[80]){
    const uint8_t *ip=r->address;
    if(r->type==DNS_A)snprintf(out,80,"%u.%u.%u.%u.in-addr.arpa",ip[3],ip[2],ip[1],ip[0]);
    else{
        const char *hex="0123456789abcdef";char *p=out;
        for(int i=15;i>=0;i--){*p++=hex[ip[i]&15];*p++='.';*p++=hex[ip[i]>>4];*p++='.';}
        strcpy(p,"ip6.arpa");
    }
}
size_t legacy_dns_answer(const LegacyDNS *dns,const uint8_t *q,size_t n,uint8_t *out,size_t cap){
    if(!dns||!q||!out||n<12||n>4096||cap<12||read16(q+2)&0x8000)return 0;
    if(cap>DNS_LIMIT)cap=DNS_LIMIT;
    memset(out,0,12);memcpy(out,q,2);uint16_t flags=(uint16_t)(0x8000|(read16(q+2)&0x0100));
    if((read16(q+2)&0x7800)!=0){put16(out+2,flags|4);return 12;} /* NOTIMP */
    if(read16(q+4)!=1||read16(q+6)||read16(q+8)){put16(out+2,flags|1);return 12;}
    char name[MAX_NAME+1];size_t end=parse_question(q,n,name);
    if(!end||end+4>cap){put16(out+2,flags|1);return 12;}
    unsigned type=read16(q+end),klass=read16(q+end+2);end+=4;
    memcpy(out+12,q+12,end-12);put16(out+4,1);
    int scope=in_domain(name,dns->suffix),exists=0;
    unsigned count=0;size_t pos=end;
    if(klass!=DNS_IN){put16(out+2,flags|5);return end;}
    for(unsigned i=0;i<dns->count;i++){
        const Record *r=&dns->records[i];
        int match=0;
        if(type==DNS_PTR&&r->reverse){char rev[80];reverse_name(r,rev);if(!strcmp(name,rev)){scope=1;match=1;}}
        else if(!strcmp(name,r->name)){exists=1;if(type==r->type)match=1;}
        if(!match)continue;
        exists=1;
        uint8_t data[256];size_t len;
        if(type==DNS_PTR)len=encode_name(data,sizeof(data),r->name);
        else{len=type==DNS_A?4:16;memcpy(data,r->address,len);}
        if(!len)continue;
        if(pos+12+len>cap){flags|=0x0200;break;}
        out[pos]=0xc0;out[pos+1]=12;put16(out+pos+2,type);put16(out+pos+4,DNS_IN);
        /* TTL=0: no stale DNS cache after control-map or daemon teardown. */
        memset(out+pos+6,0,4);put16(out+pos+10,(unsigned)len);
        memcpy(out+pos+12,data,len);pos+=12+len;count++;
    }
    if(!scope){put16(out+2,flags|5);return end;} /* refuse outsiders, no recursion */
    put16(out+2,flags|0x0400|(exists?0:3));put16(out+6,count);
    return pos;
}
#ifdef __APPLE__
static int publish_sc(LegacyDNS *dns){
    CFMutableDictionaryRef dict=NULL;
    CFMutableArrayRef suffixes=NULL,servers=NULL;
    CFStringRef suffix=NULL;
    CFNumberRef port=NULL;
    int ok=0,port_int=(int)dns->port;
    /* The iOS SDK marks these APIs unavailable. They exist in the underlying
     * configd framework on desktop Darwin; jailbreak builds may export them.
     * Resolve at runtime, never invent declarations or assume availability. */
    SCDynamicStoreRef (*create)(CFAllocatorRef,CFStringRef,SCDynamicStoreCallBack,SCDynamicStoreContext*)=NULL;
    Boolean (*add)(SCDynamicStoreRef,CFStringRef,CFPropertyListRef)=NULL;
    dns->sc_lib=dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration",RTLD_LAZY|RTLD_LOCAL);
    if(!dns->sc_lib)goto cleanup;
    create=(SCDynamicStoreRef (*)(CFAllocatorRef,CFStringRef,SCDynamicStoreCallBack,SCDynamicStoreContext*))dlsym(dns->sc_lib,"SCDynamicStoreCreate");
    add=(Boolean (*)(SCDynamicStoreRef,CFStringRef,CFPropertyListRef))dlsym(dns->sc_lib,"SCDynamicStoreAddTemporaryValue");
    dns->sc_remove=(Boolean (*)(SCDynamicStoreRef,CFStringRef))dlsym(dns->sc_lib,"SCDynamicStoreRemoveValue");
    if(!create||!add||!dns->sc_remove)goto cleanup;
    dns->store=create(NULL,CFSTR("LegacyTail MagicDNS"),NULL,NULL);
    if(!dns->store)goto cleanup;
    dns->key=CFStringCreateWithFormat(NULL,NULL,CFSTR("State:/Network/Service/LegacyTail-MagicDNS-%d-%u/DNS"),(int)getpid(),dns->port);
    dict=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    suffixes=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    servers=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    suffix=CFStringCreateWithCString(NULL,dns->suffix,kCFStringEncodingASCII);
    port=CFNumberCreate(NULL,kCFNumberIntType,&port_int);
    if(!dns->key||!dict||!suffixes||!servers||!suffix||!port)goto cleanup;
    CFArrayAppendValue(suffixes,suffix);
    CFArrayAppendValue(servers,CFSTR("127.0.0.1"));
    /* CFString literals avoid depending on private SDK declarations.
     * 10.8-era configd understands these exact schema properties. */
    CFDictionarySetValue(dict,CFSTR("SupplementalMatchDomains"),suffixes);
    CFDictionarySetValue(dict,CFSTR("ServerAddresses"),servers);
    CFDictionarySetValue(dict,CFSTR("ServerPort"),port);
    /* No IPv4/IPv6 service, no default route, no Global/DNS or Setup writes.
     * AddTemporaryValue refuses overwrite; configd removes it when this
     * dynamic store session closes, including abnormal process termination. */
    ok=add(dns->store,dns->key,dict);
cleanup:
    if(port)CFRelease(port);
    if(suffix)CFRelease(suffix);
    if(servers)CFRelease(servers);
    if(suffixes)CFRelease(suffixes);
    if(dict)CFRelease(dict);
    if(!ok){
        if(dns->key){CFRelease(dns->key);dns->key=NULL;}
        if(dns->store){CFRelease(dns->store);dns->store=NULL;}
        if(dns->sc_lib){dlclose(dns->sc_lib);dns->sc_lib=NULL;}
    }
    return ok?0:-1;
}
#endif
int legacy_dns_fd(const LegacyDNS *dns){return dns?dns->fd:-1;}
unsigned legacy_dns_port(const LegacyDNS *dns){return dns?dns->port:0;}
const char *legacy_dns_suffix(const LegacyDNS *dns){return dns?dns->suffix:NULL;}
int legacy_dns_system_published(const LegacyDNS *dns){
#ifdef __APPLE__
    return dns&&dns->store&&dns->key;
#else
    (void)dns;return 0;
#endif
}
LegacyDNS *legacy_dns_start(const cJSON *map,int install_system){
    LegacyDNS *dns=legacy_dns_from_map(map);if(!dns)return NULL;
    struct sockaddr_in loop;memset(&loop,0,sizeof(loop));loop.sin_family=AF_INET;
#ifdef __APPLE__
    loop.sin_len=sizeof(loop);
#endif
    loop.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    socklen_t len=sizeof(loop);
    dns->fd=socket(AF_INET,SOCK_DGRAM,0);
    if(dns->fd<0||dns->fd>=FD_SETSIZE||fcntl(dns->fd,F_SETFL,O_NONBLOCK)<0||
       fcntl(dns->fd,F_SETFD,FD_CLOEXEC)<0||
       bind(dns->fd,(struct sockaddr*)&loop,sizeof(loop))<0||
       getsockname(dns->fd,(struct sockaddr*)&loop,&len)<0){legacy_dns_stop(dns);return NULL;}
    dns->port=ntohs(loop.sin_port);
    printf("MagicDNS (%s): loopback UDP 127.0.0.1:%u.\n",dns->suffix,dns->port);
    if(install_system){
#ifdef __APPLE__
        if(!publish_sc(dns))puts("MagicDNS: temporary supplemental resolver published (OS acceptance not independently verified).");
        else puts("MagicDNS: system publication unavailable; use explicit loopback DNS.");
#else
        puts("MagicDNS: system publication supported only on Darwin; use explicit loopback DNS.");
#endif
    }
    fflush(stdout);return dns;
}
void legacy_dns_handle(LegacyDNS *dns){
    if(!dns||dns->fd<0)return;
    /* Bounded work each select iteration; no blocking or network recursion. */
    for(int limit=0;limit<8;limit++){
        uint8_t q[4097],reply[DNS_LIMIT];
        struct sockaddr_in src;socklen_t len=sizeof(src);
        ssize_t n=recvfrom(dns->fd,q,sizeof(q),0,(struct sockaddr*)&src,&len);
        if(n<0)return;
        if(len<sizeof(src)||src.sin_family!=AF_INET||ntohl(src.sin_addr.s_addr)!=INADDR_LOOPBACK)continue;
        size_t r=legacy_dns_answer(dns,q,(size_t)n,reply,sizeof(reply));
        if(r)(void)sendto(dns->fd,reply,r,0,(struct sockaddr*)&src,len);
    }
}
void legacy_dns_stop(LegacyDNS *dns){
    if(!dns)return;
#ifdef __APPLE__
    if(dns->store){
        if(dns->key){(void)dns->sc_remove(dns->store,dns->key);CFRelease(dns->key);}
        CFRelease(dns->store);
    }
    if(dns->sc_lib)dlclose(dns->sc_lib);
#endif
    if(dns->fd>=0)close(dns->fd);
    free(dns->records);free(dns);
}
int legacy_dns_query_cli(unsigned port,const char *name,const char *type){
    char fqdn[MAX_NAME+1];uint8_t query[DNS_LIMIT]={0},reply[DNS_LIMIT];
    int kind=!type||!strcmp(type,"A")?DNS_A:!strcmp(type,"AAAA")?DNS_AAAA:!strcmp(type,"PTR")?DNS_PTR:0;
    if(!port||port>65535||!kind||canonical(name,fqdn)){fprintf(stderr,"Invalid DNS query: port 1-65535, FQDN, type A/AAAA/PTR required.\n");return -1;}
    size_t end=encode_name(query+12,sizeof(query)-16,fqdn);
    if(!end)return -1;
    end+=12;
    uint16_t id=(uint16_t)(((unsigned)time(NULL))^(unsigned)getpid());
    put16(query,id);put16(query+4,1);put16(query+end,kind);put16(query+end+2,DNS_IN);end+=4;
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return -1;
    struct sockaddr_in addr;memset(&addr,0,sizeof(addr));addr.sin_family=AF_INET;
#ifdef __APPLE__
    addr.sin_len=sizeof(addr);
#endif
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);addr.sin_port=htons((uint16_t)port);
    struct timeval tv={2,0};int rc=-1;
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))||
       connect(fd,(struct sockaddr*)&addr,sizeof(addr))||
       send(fd,query,end,0)!=(ssize_t)end)goto done;
    ssize_t n=recv(fd,reply,sizeof(reply),0);
    if(n<12||read16(reply)!=id||!(read16(reply+2)&0x8000)||read16(reply+4)!=1)goto done;
    if(read16(reply+2)&15){fprintf(stderr,"DNS response code %u\n",read16(reply+2)&15);goto done;}
    if((size_t)n<end||memcmp(query+12,reply+12,end-12))goto done;
    unsigned count=read16(reply+6);size_t off=end;unsigned printed=0;
    for(unsigned i=0;i<count;i++){
        if(off+12>(size_t)n||reply[off]!=0xc0||reply[off+1]!=12)goto done;
        unsigned rr=read16(reply+off+2),klass=read16(reply+off+4),len=read16(reply+off+10);off+=12;
        if(off+len>(size_t)n)goto done;
        if(klass==DNS_IN&&rr==(unsigned)kind){
            char addrstr[INET6_ADDRSTRLEN];
            if(kind==DNS_A&&len==4&&inet_ntop(AF_INET,reply+off,addrstr,sizeof(addrstr))){puts(addrstr);printed++;}
            else if(kind==DNS_AAAA&&len==16&&inet_ntop(AF_INET6,reply+off,addrstr,sizeof(addrstr))){puts(addrstr);printed++;}
            else if(kind==DNS_PTR){
                char ptrname[MAX_NAME+1];size_t j=off,k=0;
                while(j<off+len){
                    unsigned l=reply[j++];if(!l)break;
                    if(l>63||j+l>off+len||k+l+(k?1:0)>MAX_NAME)goto done;
                    if(k)ptrname[k++]='.';
                    memcpy(ptrname+k,reply+j,l);k+=l;j+=l;
                }
                if(j!=off+len||!k||reply[j-1]!=0)goto done;
                ptrname[k]=0;char norm[MAX_NAME+1];if(canonical(ptrname,norm))goto done;
                puts(norm);printed++;
            }
        }
        off+=len;
    }
    if(!printed)fprintf(stderr,"No matching DNS records.\n");
    rc=printed?0:-1;
done:close(fd);return rc;
}
