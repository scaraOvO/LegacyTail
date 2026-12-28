#define _POSIX_C_SOURCE 200809L
#include "legacy_ping.h"
#include "legacy_derp.h"
#include "legacy_tun.h"
#include <signal.h>
#include <mbedtls/platform_util.h>
#include "wireguard.h"
#include "wireguard-filter.h"
#include "crypto.h"
#include "esp_random.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/select.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#ifdef __APPLE__
#include <mach/mach_time.h>
#else
#include <time.h>
#endif

uint32_t wireguard_sys_now(void){
#ifdef __APPLE__
    mach_timebase_info_data_t tb;mach_timebase_info(&tb);
    return (uint32_t)((mach_absolute_time()/1000000)*tb.numer/tb.denom);
#else
    struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint32_t)((uint64_t)t.tv_sec*1000+t.tv_nsec/1000000);
#endif
}
void wireguard_random_bytes(void *bytes,size_t len){esp_fill_random(bytes,len);}
void wireguard_tai64n_now(uint8_t *output){
    struct timeval t;gettimeofday(&t,NULL);
    uint64_t sec=(uint64_t)t.tv_sec+UINT64_C(0x400000000000000a);
    U64TO8_BIG(output,sec);
    U32TO8_BIG(output+8,(uint32_t)t.tv_usec*1000);
}
bool wireguard_is_under_load(void){return false;}
static uint16_t sum(const uint8_t *b,size_t n){
    uint32_t s=0;while(n>=2){s+=((uint32_t)b[0]<<8)|b[1];b+=2;n-=2;}
    if(n)s+=(uint32_t)*b<<8;while(s>>16)s=(s&65535)+(s>>16);return (uint16_t)~s;
}
static void cksum(uint8_t *b,size_t n,size_t off){uint16_t v=sum(b,n);b[off]=v>>8;b[off+1]=v;}
static int parse_ep(const char *s,struct sockaddr_in *out){
    const char *p=strrchr(s,':');if(!p||p==s||p-s>=16)return -1;
    char ip[16];memcpy(ip,s,p-s);ip[p-s]=0;char *end;long port=strtol(p+1,&end,10);
    if(*end||port<1||port>65535)return -1;
    memset(out,0,sizeof(*out));out->sin_family=AF_INET;out->sin_port=htons(port);
#ifdef __APPLE__
    out->sin_len=sizeof(*out);
#endif
    return inet_pton(AF_INET,ip,&out->sin_addr)==1?0:-1;
}
static int recv_wait(int fd,uint8_t *p,size_t n,uint32_t start,uint32_t limit){
    while((uint32_t)(wireguard_sys_now()-start)<limit){
        uint32_t rem=limit-(uint32_t)(wireguard_sys_now()-start);
        struct timeval tv={rem/1000,(rem%1000)*1000};fd_set r;FD_ZERO(&r);FD_SET(fd,&r);
        int s=select(fd+1,&r,NULL,NULL,&tv);if(s<0&&errno==EINTR)continue;if(s<=0)return -1;
        ssize_t k=recv(fd,p,n,0);if(k>0)return (int)k;
    }return -1;
}
#ifdef __APPLE__
mbedtls_ms_time_t mbedtls_ms_time(void){mach_timebase_info_data_t tb;mach_timebase_info(&tb);return (mbedtls_ms_time_t)((mach_absolute_time()/1000000)*tb.numer/tb.denom);}
#endif
typedef struct {int fd;LegacyDerp *derp;} PingTransport;
static int tx(PingTransport *t,const void *p,size_t n){return t->derp?legacy_derp_send(t->derp,p,n):send(t->fd,p,n,0)==(ssize_t)n?0:-1;}
static int rx(PingTransport *t,uint8_t *p,size_t n,uint32_t start,uint32_t limit){
    if(!t->derp)return recv_wait(t->fd,p,n,start,limit);
    uint32_t elapsed=wireguard_sys_now()-start;if(elapsed>=limit)return -1;
    return legacy_derp_recv(t->derp,p,n,limit-elapsed);
}
static int send_packet(PingTransport *t,struct wireguard_keypair *k,const uint8_t *packet,size_t n){
    if(!k->valid||!k->sending_valid||wireguard_expired(k->keypair_millis,REJECT_AFTER_TIME)||k->sending_counter>=REJECT_AFTER_MESSAGES||n>1280)return -1;
    uint8_t p[16+1280+16]={0};size_t pad=(n+15)&~(size_t)15;p[0]=4;U32TO8_LITTLE(p+4,k->remote_index);
    uint64_t ctr=k->sending_counter++;U64TO8_LITTLE(p+8,ctr);
    memcpy(p+16,packet,n);wireguard_aead_encrypt(p+16,p+16,pad,NULL,0,ctr,k->sending_key);
    return tx(t,p,pad+32);
}
static int echo_reply_matches(const uint8_t *p,size_t len,const uint8_t *request,size_t req_len){
    if(len<28||p[0]!=0x45||p[9]!=1)return 0;
    size_t iplen=((size_t)p[2]<<8)|p[3];
    if(iplen!=req_len||iplen>len||(p[6]&0x3f)||p[7]||sum(p,20)!=0||sum(p+20,iplen-20)!=0)return 0;
    return !memcmp(p+12,request+16,4)&&!memcmp(p+16,request+12,4)&&p[20]==0&&p[21]==0&&
        !memcmp(p+24,request+24,req_len-24);
}
static volatile sig_atomic_t stop_tunnel;
static void stop_signal(int sig){(void)sig;stop_tunnel=1;}
/* Short-lived one-peer /32 tunnel. Avoid serving unsolicited local services.
   The selected peer enforces its own inbound tailnet policy. */
static int system_tunnel(PingTransport *t,struct wireguard_keypair *k,const char *src,const char *dst){
    if(!t->derp)return -1;
    LegacyFlowTable flows={0};
    if(inet_pton(AF_INET,src,flows.local)!=1||inet_pton(AF_INET,dst,flows.remote)!=1)return -1;
    char name[32];int tun=legacy_utun_open(src,dst,name,sizeof(name));if(tun<0)return -1;
    int net=legacy_derp_fd(t->derp);
    if(tun>=FD_SETSIZE||net<0||net>=FD_SETSIZE){close(tun);return -1;}
    stop_tunnel=0;void (*old_int)(int)=signal(SIGINT,stop_signal),(*old_term)(int)=signal(SIGTERM,stop_signal);
    puts("SYSTEM TUNNEL READY: one IPv4 peer only. Try system ping/SSH in another SSH session.");
    puts("Automatically closes after 90 seconds; Ctrl-C stops earlier. No DNS/default route changes.");
    fflush(stdout);
    uint32_t start=wireguard_sys_now(),last_tx=start,txcount=0,rxcount=0,dropped=0;
    int rc=0;
    /* No rekey or reconnect yet, so bound this first live session to 90 seconds.
       Only consume authenticated, fresh transport packets for our own addresses. */
    while(!stop_tunnel&&(uint32_t)(wireguard_sys_now()-start)<90000u){
        if(legacy_derp_failed(t->derp)){rc=-1;break;}
        fd_set rf;FD_ZERO(&rf);FD_SET(tun,&rf);FD_SET(net,&rf);
        struct timeval tv={0,250000};int pending=legacy_derp_pending(t->derp);
        if(pending){tv.tv_sec=0;tv.tv_usec=0;}
        int r=select((tun>net?tun:net)+1,&rf,NULL,NULL,&tv);
        if(r<0){if(errno==EINTR)continue;perror("tunnel select");rc=-1;break;}
        uint32_t now=wireguard_sys_now();
        if(FD_ISSET(tun,&rf)){
            uint8_t p[1280];int n=legacy_tun_recv(tun,p,sizeof(p));
            if(n>0&&legacy_flow_allow(&flows,p,n,1,now)){
                if(send_packet(t,k,p,n)){rc=-1;break;}txcount++;last_tx=now;
                if(txcount==1){printf("First system IP packet transmitted (%d bytes).\n",n);fflush(stdout);}
            }else if(n>0)dropped++;
        }
        if(pending||FD_ISSET(net,&rf)){
            uint8_t b[2048],plain[2048];
            int n=legacy_derp_recv(t->derp,b,sizeof(b),2500);
            if(n>0&&wireguard_get_message_type(b,n)==MESSAGE_TRANSPORT_DATA&&U8TO32_LITTLE(b+4)==k->local_index){
                uint64_t ctr=U8TO64_LITTLE(b+8);
                if(ctr<REJECT_AFTER_MESSAGES&&!wireguard_expired(k->keypair_millis,REJECT_AFTER_TIME)&&
                    wireguard_decrypt_packet(plain,b+16,n-16,ctr,k)&&wireguard_check_replay(k,ctr)){
                    if(n>32&&n-32>=20){
                        size_t actual=((size_t)plain[2]<<8)|plain[3];
                        if(actual<=n-32&&legacy_flow_allow(&flows,plain,actual,0,now)&&sum(plain,(plain[0]&15)*4)==0){
                            if(!legacy_tun_send(tun,plain,actual)){
                                rxcount++;if(rxcount==1){printf("First authenticated system IP reply delivered (%lu bytes).\n",(unsigned long)actual);fflush(stdout);}
                            }
                        }else dropped++;
                    }
                }
                crypto_zero(plain,sizeof(plain));
            }
        }
        if((uint32_t)(now-last_tx)>=15000u){uint8_t empty[1]={0};if(send_packet(t,k,empty,0)){rc=-1;break;}last_tx=now;}
    }
    close(tun);signal(SIGINT,old_int);signal(SIGTERM,old_term);
    printf("System tunnel closed; interface removed. TX=%lu RX=%lu dropped=%lu.\n",(unsigned long)txcount,(unsigned long)rxcount,(unsigned long)dropped);
    return rc;
}
static int ping_transport(PingTransport *t,const uint8_t private_key[32],const uint8_t remote_key[32],const char *src,const char *dst,int tun_mode){
    struct in_addr from,to;
    if(inet_pton(AF_INET,src,&from)!=1||inet_pton(AF_INET,dst,&to)!=1)return -1;
    struct wireguard_device *d=calloc(1,sizeof(*d));int rc=-1;
    if(!d)return -1;wireguard_init();
    struct wireguard_peer *peer=&d->peers[0];
    if(!wireguard_device_init(d,private_key)||!wireguard_peer_init(d,peer,remote_key,NULL))goto done;
    printf("Trying WireGuard over %s.\n",t->derp?"DERP":"direct UDP");fflush(stdout);
    uint8_t buf[2048];
    for(int attempt=0;attempt<3&&!peer->curr_keypair.valid;attempt++){
        struct message_handshake_initiation init;
        if(!wireguard_create_handshake_initiation(d,peer,&init))goto done;
        if(tx(t,&init,sizeof(init)))continue;
        uint32_t start=wireguard_sys_now();int n;
        while((n=rx(t,buf,sizeof(buf),start,t->derp?8000:3500))>0){
            int typ=wireguard_get_message_type(buf,n);
            if(typ==MESSAGE_COOKIE_REPLY && U8TO32_LITTLE(buf+4)==peer->handshake.local_index){
                wireguard_process_cookie_message(d,peer,(struct message_cookie_reply*)buf);break;}
            if(typ==MESSAGE_HANDSHAKE_RESPONSE&&U8TO32_LITTLE(buf+8)==peer->handshake.local_index&&
                wireguard_check_mac1(d,buf,n-32,buf+n-32)&&
                wireguard_process_handshake_response(d,peer,(struct message_handshake_response*)buf)){
                wireguard_start_session(peer,true);break;}
        }
    }
    if(!peer->curr_keypair.valid){printf("%s WireGuard handshake timed out.\n",t->derp?"DERP":"Direct");goto done;}
    puts("Authenticated WireGuard handshake completed.");
    if(tun_mode){rc=system_tunnel(t,&peer->curr_keypair,src,dst);goto done;}
    uint8_t req[60]={0};req[0]=0x45;req[2]=0;req[3]=sizeof(req);req[6]=0x40;req[8]=64;req[9]=1;
    memcpy(req+12,&from,4);memcpy(req+16,&to,4);esp_fill_random(req+4,2);
    req[20]=8;esp_fill_random(req+24,sizeof(req)-24);cksum(req,20,10);cksum(req+20,sizeof(req)-20,2);
    uint32_t start=wireguard_sys_now();struct wireguard_keypair *k=&peer->curr_keypair;
    if(send_packet(t,k,req,sizeof(req)))goto done;
    int n;
    while((n=rx(t,buf,sizeof(buf),start,t->derp?12000:4500))>0){
        if(wireguard_get_message_type(buf,n)!=MESSAGE_TRANSPORT_DATA||U8TO32_LITTLE(buf+4)!=k->local_index)continue;
        uint64_t ctr=U8TO64_LITTLE(buf+8);if(ctr>=REJECT_AFTER_MESSAGES||wireguard_expired(k->keypair_millis,REJECT_AFTER_TIME))continue;
        uint8_t plain[2048];if(!wireguard_decrypt_packet(plain,buf+16,n-16,ctr,k)||!wireguard_check_replay(k,ctr))continue;
        if(echo_reply_matches(plain,n-32,req,sizeof(req))){
            printf("SUCCESS: authenticated ICMP echo reply from %s, %lu ms (%s WireGuard).\n",dst,(unsigned long)(wireguard_sys_now()-start),t->derp?"DERP":"direct");
            rc=0;crypto_zero(plain,sizeof(plain));break;}
        crypto_zero(plain,sizeof(plain));
    }
    if(rc)puts("WireGuard session authenticated but no matching ICMP echo reply (peer ACL or path may block ping).");
done: crypto_zero(d,sizeof(*d));free(d);return rc;
}
int legacy_ping_direct(const uint8_t private_key[32],const uint8_t remote_key[32],const char *src,const char *dst,const char *endpoint){
    struct sockaddr_in ep;if(parse_ep(endpoint,&ep))return -1;
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return -1;
    if(fd>=FD_SETSIZE||connect(fd,(struct sockaddr*)&ep,sizeof(ep))){close(fd);return -1;}
    printf("Trying direct UDP endpoint %s.\n",endpoint);
    PingTransport t={fd,NULL};int r=ping_transport(&t,private_key,remote_key,src,dst,0);close(fd);return r;
}
static int ping_via_derp_mode(const uint8_t priv[32],const uint8_t peer[32],const char *src,const char *dst,const char *host,const char *dial,const char *cert,const char *pin,int allow_insecure,int port,const unsigned char *ca,size_t ca_len,int tun_mode){
    LegacyDerp *d=legacy_derp_open(host,dial,cert,pin,allow_insecure,1,port,priv,peer,ca,ca_len);if(!d)return -1;
    PingTransport t={-1,d};int r=ping_transport(&t,priv,peer,src,dst,tun_mode);
    legacy_derp_close(d);return r;
}
int ping_via_derp_config(const uint8_t priv[32],const uint8_t peer[32],const char *src,const char *dst,const char *host,const char *dial,const char *cert,const char *pin,int allow_insecure,int port,const unsigned char *ca,size_t ca_len){
    return ping_via_derp_mode(priv,peer,src,dst,host,dial,cert,pin,allow_insecure,port,ca,ca_len,0);
}
int legacy_ping_via_derp(const uint8_t priv[32],const uint8_t peer[32],const char *src,const char *dst,const char *host,int port,const unsigned char *ca,size_t ca_len){
    return ping_via_derp_config(priv,peer,src,dst,host,host,host,getenv("LEGACYTAIL_DERP_PIN"),0,port,ca,ca_len);
}
static int key_decode(const char *s,uint8_t out[32]){
    if(!s||strncmp(s,"nodekey:",8)||strlen(s+8)!=64)return -1;
    for(int i=0;i<32;i++){char b[]={s[8+2*i],s[9+2*i],0};if(!isxdigit((unsigned char)b[0])||!isxdigit((unsigned char)b[1]))return -1;out[i]=strtoul(b,NULL,16);}
    return 0;
}
static int addr4(const char *value,char out[16]){
    if(!value)return -1;const char *p=strchr(value,'/');if(!p||strcmp(p,"/32")||p-value>=16)return -1;
    memcpy(out,value,p-value);out[p-value]=0;struct in_addr a;
    if(inet_pton(AF_INET,out,&a)!=1||((ntohl(a.s_addr)&0xffc00000u)!=0x64400000u))return -1;return 0;
}
int legacy_ping_map(const cJSON *map,const uint8_t *node_priv,const char *target,int derp_only,int tun_mode,int (*set_region)(void*,int),void *ctx){
    const cJSON *tka=cJSON_GetObjectItemCaseSensitive(map,"TKAInfo");if(tka&&!cJSON_IsNull(tka)){puts("Tailnet Lock verification not implemented; refusing data-plane test.");return -1;}
    char src[16],dst[16];struct in_addr test;if(inet_pton(AF_INET,target,&test)!=1){puts("Target must be a peer's Tailnet IPv4.");return -1;}
    const cJSON *node=cJSON_GetObjectItemCaseSensitive(map,"Node"),*item=NULL;src[0]=0;
    cJSON_ArrayForEach(item,cJSON_GetObjectItemCaseSensitive(node,"Addresses")){if(!addr4(cJSON_GetStringValue(item),src))break;src[0]=0;}
    if(!*src){puts("No valid local IPv4 address.");return -1;}
    const cJSON *peer=NULL;const cJSON *lists[2]={cJSON_GetObjectItemCaseSensitive(map,"Peers"),cJSON_GetObjectItemCaseSensitive(map,"PeersChanged")};
    for(int i=0;i<2;i++){const cJSON *candidate=NULL;cJSON_ArrayForEach(candidate,lists[i]){
        cJSON_ArrayForEach(item,cJSON_GetObjectItemCaseSensitive(candidate,"Addresses")){
            if(!addr4(cJSON_GetStringValue(item),dst)&&!strcmp(dst,target)){peer=candidate;break;}}
        if(peer)break;}if(peer)break;}
    if(!peer){puts("Selected peer not in initial map. Ensure both devices are in the same Tailnet and policy permits access.");return -1;}
    if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(peer,"Expired"))){puts("Peer key expired.");return -1;}
    uint8_t remote[32];if(key_decode(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(peer,"Key")),remote)){puts("Missing peer node key.");return -1;}
    int tried=0;
    if(!derp_only) cJSON_ArrayForEach(item,cJSON_GetObjectItemCaseSensitive(peer,"Endpoints")){
        const char *ep=cJSON_GetStringValue(item);struct sockaddr_in a;
        if(ep&&parse_ep(ep,&a)==0&&wg_endpoint_ip4_is_valid_underlay(ntohl(a.sin_addr.s_addr))){
            /* Do not contact arbitrary addresses; use only authenticated peer-advertised endpoints. */
            if(++tried>5)break;
            if(!legacy_ping_direct(node_priv,remote,src,target,ep))return 0;
        }
    }
    if(!tried&&!derp_only)puts("No usable IPv4 direct endpoints in map.");
    int region=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(peer,"HomeDERP"));
    if(!region){const char *v=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(peer,"DERP"));if(v&&strncmp(v,"127.3.3.40:",11)==0)region=atoi(v+11);}
    if(region<=0||region>65535){puts("Peer has no DERP home region in authenticated map.");return -1;}
    const cJSON *regions=cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(map,"DERPMap"),"Regions");
    char reg[8];snprintf(reg,sizeof(reg),"%d",region);
    const cJSON *nodes=cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(regions,reg),"Nodes");
    printf("Peer home DERP region: %d.\n",region);
    if(!cJSON_IsArray(nodes)){puts("No DERP nodes in map.");return -1;}
    if(set_region&&set_region(ctx,region)){puts("Failed to advertise DERP home; trying relay anyway.");}
    const unsigned char *ca=legacy_ca_roots;size_t ca_len=legacy_ca_roots_size;unsigned char *custom=NULL;
    const char *ca_file=getenv("LEGACYTAIL_DERP_CA");
    if(ca_file&&*ca_file){FILE *f=fopen(ca_file,"rb");if(!f){perror("DERP CA");return -1;}
        custom=malloc(1048577);if(!custom){fclose(f);return -1;}
        ca_len=fread(custom,1,1048576,f);int bad=ferror(f)||!feof(f)||!ca_len;fclose(f);
        if(bad){free(custom);puts("Invalid DERP CA file size.");return -1;}
        custom[ca_len++]=0;ca=custom;
    }
    int count=0,rc=-1;const cJSON *n=NULL;
    cJSON_ArrayForEach(n,nodes){
        const char *host=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"HostName"));
        const char *ip4=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"IPv4"));
        const char *cert=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"CertName"));
        int port=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(n,"DERPPort"));if(!port)port=443;
        printf("DERP node: HostName=%s IPv4=%s port=%d STUNOnly=%s InsecureForTests=%s CertName=%s\n",
            host?host:"(missing)",ip4?ip4:"(DNS)",port,
            cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"STUNOnly"))?"yes":"no",
            cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"InsecureForTests"))?"yes":"no",cert&&*cert?cert:"(hostname)");
        if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"STUNOnly"))){puts("Skipping STUN-only node.");continue;}
        int map_insecure=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"InsecureForTests"));
        if(map_insecure)puts("DERP map permits test-only insecure TLS; local opt-in required.");
        if((!host||!*host)&&ip4&&strcmp(ip4,"none"))host=ip4;
        if(!host||!*host){puts("Skipping node without hostname/address.");continue;}
        const char *dial=host;struct in_addr addr;
        if(ip4&&*ip4&&inet_pton(AF_INET,ip4,&addr)==1)dial=ip4;
        const char *pin=getenv("LEGACYTAIL_DERP_PIN");
        if(cert&&!strncmp(cert,"sha256-raw:",11)){
            // Authenticated tailcontrol map provides an explicit certificate fingerprint.
            // Prefer this pin, refuse any silent override from the process environment.
            if(pin&&*pin)puts("Authenticated map pin takes precedence over local test pin.");
            pin=cert;cert=host;
        }
        if(!cert||!*cert)cert=host;
        if(++count>2)break;
        const char *opt=getenv("LEGACYTAIL_ALLOW_INSECURE_DERP");
        int allow_insecure=map_insecure&&opt&&!strcmp(opt,"1")&&(!pin||!*pin)&&(!ca_file||!*ca_file);
        if(map_insecure&&!allow_insecure)puts("DERP TLS verification remains mandatory (no local insecure opt-in or explicit trust configured).");
        if(!ping_via_derp_mode(node_priv,remote,src,target,host,dial,cert,pin,allow_insecure,port,ca,ca_len,tun_mode)){rc=0;break;}
    }
    if(!count)puts("No eligible DERP relay node; all entries skipped.");
    free(custom);return rc;
}
