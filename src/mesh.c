#define _POSIX_C_SOURCE 200809L
#include "legacy_mesh.h"
#include "legacy_derp.h"
#include "legacy_disco.h"
#include "legacy_tun.h"
#include "wireguard.h"
#include "wireguard-filter.h"
#include "crypto.h"
#include <arpa/inet.h>
#include <sys/select.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>
#define MAX_PEERS WIREGUARD_MAX_PEERS
#define MAX_REGIONS 16
#define QMAX 4
typedef struct {
    char ip[16];uint8_t addr[4];int region,route_added;
    LegacyFlowTable flows;struct wireguard_peer *wg;
    uint8_t queue[QMAX][1280];uint16_t qlen[QMAX];unsigned queued;
    uint32_t attempted,last_tx,last_use,last_disco;unsigned attempts;
    uint8_t disco[32];int have_disco;
} Peer;
typedef struct{int id;LegacyDerp *d;uint32_t attempted;} Relay;
typedef struct{
    struct wireguard_device *dev;const cJSON *map;
    Peer peers[MAX_PEERS];unsigned count;
    Relay relays[MAX_REGIONS];unsigned regions;int home;
    unsigned char *custom_ca;const unsigned char *ca;size_t ca_len;
    const char *ca_file;char local[16],iface[32];uint8_t local_addr[4];
    int tun;uint32_t tx,rx,drop;
    uint8_t disco_private[32];
} Mesh;
volatile sig_atomic_t legacy_mesh_stopping=0;
static uint16_t be16(const uint8_t*p){return ((uint16_t)p[0]<<8)|p[1];}
static uint16_t checksum(const uint8_t*p,size_t n){uint32_t v=0;for(;n>=2;n-=2,p+=2)v+=be16(p);if(n)v+=*p<<8;while(v>>16)v=(v&65535)+(v>>16);return ~v;}
static int addr(const char*s,char out[16],uint8_t b[4]){
    if(!s)return -1;const char *p=strchr(s,'/');if(!p||strcmp(p,"/32")||p-s>=16)return -1;
    memcpy(out,s,p-s);out[p-s]=0;
    struct in_addr a;if(inet_pton(AF_INET,out,&a)!=1||((ntohl(a.s_addr)&0xffc00000u)!=0x64400000u))return -1;
    memcpy(b,&a,4);return 0;
}
static int parse_key(const char*s,uint8_t b[32]){
    if(!s||strncmp(s,"nodekey:",8)||strlen(s+8)!=64)return -1;
    for(unsigned i=0;i<32;i++){char t[]={s[8+2*i],s[9+2*i],0};if(!isxdigit((unsigned char)t[0])||!isxdigit((unsigned char)t[1]))return -1;b[i]=(uint8_t)strtoul(t,NULL,16);}
    return 0;
}
static int region_of(const cJSON*p){
    int r=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(p,"HomeDERP"));
    if(!r){const char *v=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(p,"DERP"));if(v&&!strncmp(v,"127.3.3.40:",11))r=atoi(v+11);}
    return r>0&&r<65536?r:0;
}
static const cJSON *region_nodes(const Mesh*m,int r){
    char s[8];snprintf(s,sizeof(s),"%d",r);
    return cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(m->map,"DERPMap"),"Regions"),s),"Nodes");
}
static Relay* relay_slot(Mesh*m,int region){
    for(unsigned j=0;j<m->regions;j++)if(m->relays[j].id==region)return &m->relays[j];
    if(m->regions>=MAX_REGIONS)return NULL;
    Relay *r=&m->relays[m->regions++];r->id=region;return r;
}
static LegacyDerp *connect_region(Mesh*m,int region,int preferred){
    Relay*r=relay_slot(m,region);if(!r)return NULL;
    if(r->d&&legacy_derp_failed(r->d)){legacy_derp_close(r->d);r->d=NULL;}
    if(r->d)return r->d;
    uint32_t now=wireguard_sys_now();if(r->attempted&&(uint32_t)(now-r->attempted)<10000)return NULL;r->attempted=now;
    const cJSON *n=NULL;int count=0;uint8_t zero[32]={0};
    cJSON_ArrayForEach(n,region_nodes(m,region)){
        if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"STUNOnly")))continue;
        const char *host=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"HostName"));
        const char *ip4=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"IPv4"));
        const char *cert=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(n,"CertName"));
        if((!host||!*host)&&ip4&&strcmp(ip4,"none"))host=ip4;if(!host||!*host)continue;
        const char *dial=host;struct in_addr test;if(ip4&&inet_pton(AF_INET,ip4,&test)==1)dial=ip4;
        const char *pin=getenv("LEGACYTAIL_DERP_PIN");
        if(cert&&!strncmp(cert,"sha256-raw:",11)){pin=cert;cert=host;}if(!cert||!*cert)cert=host;
        int port=cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(n,"DERPPort"));if(!port)port=443;
        const char *opt=getenv("LEGACYTAIL_ALLOW_INSECURE_DERP");
        int insecure=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(n,"InsecureForTests"))&&opt&&!strcmp(opt,"1")&&(!pin||!*pin)&&(!m->ca_file||!*m->ca_file);
        if(++count>2)break;
        r->d=legacy_derp_open(host,dial,cert,pin,insecure,preferred,port,m->dev->private_key,zero,m->ca,m->ca_len);
        if(r->d){printf("DERP region %d connected%s.\n",region,preferred?" (home)":"");fflush(stdout);return r->d;}
    }
    return NULL;
}
static int load_ca(Mesh*m){
    m->ca=legacy_ca_roots;m->ca_len=legacy_ca_roots_size;m->ca_file=getenv("LEGACYTAIL_DERP_CA");
    if(!m->ca_file||!*m->ca_file)return 0;
    FILE*f=fopen(m->ca_file,"rb");if(!f){perror("DERP CA");return -1;}
    m->custom_ca=malloc(1048577);if(!m->custom_ca){fclose(f);return -1;}
    m->ca_len=fread(m->custom_ca,1,1048576,f);int bad=ferror(f)||!feof(f)||!m->ca_len;fclose(f);
    if(bad)return -1;m->custom_ca[m->ca_len++]=0;m->ca=m->custom_ca;return 0;
}
static int load_map(Mesh*m,const uint8_t *priv){
    const cJSON *tka=cJSON_GetObjectItemCaseSensitive(m->map,"TKAInfo");if(tka&&!cJSON_IsNull(tka)){puts("Tailnet Lock requires signature verification; refusing mesh.");return -1;}
    const cJSON *node=cJSON_GetObjectItemCaseSensitive(m->map,"Node"),*a=NULL;
    cJSON_ArrayForEach(a,cJSON_GetObjectItemCaseSensitive(node,"Addresses")){if(!addr(cJSON_GetStringValue(a),m->local,m->local_addr))break;}
    if(!a){puts("No local IPv4 in map.");return -1;}
    wireguard_init();if(!wireguard_device_init(m->dev,priv))return -1;
    legacy_disco_key_derive(priv,m->disco_private);
    const cJSON *lists[2]={cJSON_GetObjectItemCaseSensitive(m->map,"Peers"),cJSON_GetObjectItemCaseSensitive(m->map,"PeersChanged")};
    for(int i=0;i<2;i++){const cJSON *p=NULL;cJSON_ArrayForEach(p,lists[i]){
        if(m->count>=MAX_PEERS){puts("Peer table capacity reached; remaining nodes not routed.");break;}
        if(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(p,"Expired")))continue;
        int reg=region_of(p);if(!reg||!cJSON_IsArray(region_nodes(m,reg)))continue;
        uint8_t key[32];if(parse_key(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(p,"Key")),key))continue;
        Peer *x=&m->peers[m->count];const cJSON *a=NULL;
        cJSON_ArrayForEach(a,cJSON_GetObjectItemCaseSensitive(p,"Addresses")){if(!addr(cJSON_GetStringValue(a),x->ip,x->addr))break;}
        if(!a||!memcmp(x->addr,m->local_addr,4))continue;
        int duplicate=0;for(unsigned j=0;j<m->count;j++)if(!memcmp(x->addr,m->peers[j].addr,4)||crypto_equal(key,m->peers[j].wg->public_key,32))duplicate=1;
        if(duplicate)continue;
        if(!relay_slot(m,reg))continue;
        x->wg=&m->dev->peers[m->count];if(!wireguard_peer_init(m->dev,x->wg,key,NULL))continue;
        x->have_disco=legacy_disco_key_decode(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(p,"DiscoKey")),x->disco)==0;
        x->region=reg;memcpy(x->flows.local,m->local_addr,4);memcpy(x->flows.remote,x->addr,4);
        m->count++;
    }}
    if(!m->count){puts("No visible IPv4 peer with DERP region.");return -1;}
    int home=region_of(node);m->home=home&&cJSON_IsArray(region_nodes(m,home))&&relay_slot(m,home)?home:m->peers[0].region;
    return 0;
}
static Peer *by_ip(Mesh*m,const uint8_t ip[4]){
    for(unsigned i=0;i<m->count;i++)if(m->peers[i].route_added&&!memcmp(ip,m->peers[i].addr,4))return &m->peers[i];return NULL;
}
static Peer *by_key(Mesh*m,const uint8_t key[32]){
    for(unsigned i=0;i<m->count;i++)if(m->peers[i].route_added&&crypto_equal(key,m->peers[i].wg->public_key,32))return &m->peers[i];return NULL;
}
static int tx_data(Mesh*m,Peer*p,const uint8_t*packet,size_t n){
    struct wireguard_keypair *k=wg_peer_tx_keypair(p->wg);if(!k||!wg_peer_can_send(p->wg)||n>1280)return -1;
    LegacyDerp*d=connect_region(m,p->region,p->region==m->home);if(!d)return -1;
    uint8_t b[1312]={0};size_t padded=(n+15)&~(size_t)15;b[0]=4;U32TO8_LITTLE(b+4,k->remote_index);
    uint64_t ctr=k->sending_counter++;U64TO8_LITTLE(b+8,ctr);if(n)memcpy(b+16,packet,n);
    wireguard_aead_encrypt(b+16,b+16,padded,NULL,0,ctr,k->sending_key);
    if(legacy_derp_send_to(d,p->wg->public_key,b,padded+32))return -1;
    p->last_tx=wireguard_sys_now();if(n)m->tx++;return 0;
}
static void queue(Peer*p,const uint8_t*buf,size_t n){
    if(p->queued==QMAX){memmove(p->queue,p->queue+1,(QMAX-1)*1280);memmove(p->qlen,p->qlen+1,(QMAX-1)*sizeof(uint16_t));p->queued--;}
    memcpy(p->queue[p->queued],buf,n);p->qlen[p->queued++]=n;
}
static void flush_queue(Mesh*m,Peer*p){
    unsigned sent=0;while(sent<p->queued&&!tx_data(m,p,p->queue[sent],p->qlen[sent]))sent++;
    if(sent){unsigned rest=p->queued-sent;memmove(p->queue,p->queue+sent,rest*1280);memmove(p->qlen,p->qlen+sent,rest*sizeof(uint16_t));p->queued=rest;}
}
static void initiate(Mesh*m,Peer*p,uint32_t now){
    if(p->attempted&&(uint32_t)(now-p->attempted)<5000)return;
    if(p->attempts>=5&&(uint32_t)(now-p->attempted)<30000)return;
    if(p->attempts>=5)p->attempts=0;
    p->attempted=now;p->attempts++;
    LegacyDerp*d=connect_region(m,p->region,p->region==m->home);if(!d)return;
    struct message_handshake_initiation init;
    if(wireguard_create_handshake_initiation(m->dev,p->wg,&init))legacy_derp_send_to(d,p->wg->public_key,&init,sizeof(init));
}
static void process_rx(Mesh*m,Relay*r,Peer*p,uint8_t*b,size_t n){
    int t=wireguard_get_message_type(b,n);struct wireguard_peer*w=p->wg;uint32_t now=wireguard_sys_now();
    if(p->have_disco&&n>=6&&!memcmp(b,"TS\xf0\x9f\x92\xac",6)){
        if(!p->last_disco||(uint32_t)(now-p->last_disco)>=100){
            uint8_t pong[110];int count=legacy_disco_pong(m->disco_private,p->disco,w->public_key,(uint16_t)r->id,b,n,pong,sizeof(pong));
            if(count>0&&!legacy_derp_send_to(r->d,w->public_key,pong,count)){
                p->last_disco=now;printf("DISCO ping replied: %s via DERP %d.\n",p->ip,r->id);fflush(stdout);
            }
        }return;
    }
    if(t==MESSAGE_HANDSHAKE_RESPONSE&&U8TO32_LITTLE(b+8)==w->handshake.local_index&&wireguard_check_mac1(m->dev,b,n-32,b+n-32)&&
       wireguard_process_handshake_response(m->dev,w,(struct message_handshake_response*)b)){
        wireguard_start_session(w,true);p->attempts=0;p->attempted=0;printf("WireGuard session ready: %s\n",p->ip);fflush(stdout);flush_queue(m,p);return;
    }
    if(t==MESSAGE_COOKIE_REPLY&&U8TO32_LITTLE(b+4)==w->handshake.local_index){wireguard_process_cookie_message(m->dev,w,(struct message_cookie_reply*)b);p->attempted=0;return;}
    if(t==MESSAGE_HANDSHAKE_INITIATION&&wireguard_check_mac1(m->dev,b,n-32,b+n-32)){
        struct wireguard_peer *found=wireguard_process_initiation_message(m->dev,(struct message_handshake_initiation*)b);
        if(found==w){struct message_handshake_response msg;if(wireguard_create_handshake_response(m->dev,w,&msg)){
            wireguard_start_session(w,false);legacy_derp_send_to(r->d,w->public_key,&msg,sizeof(msg));printf("Inbound WireGuard handshake accepted: %s\n",p->ip);fflush(stdout);}}
        return;
    }
    if(t!=MESSAGE_TRANSPORT_DATA)return;
    struct wireguard_keypair*k=get_peer_keypair_for_idx(w,U8TO32_LITTLE(b+4));
    if(!k||!k->valid||!k->receiving_valid||wireguard_expired(k->keypair_millis,REJECT_AFTER_TIME))return;
    uint64_t ctr=U8TO64_LITTLE(b+8);uint8_t plain[2048];
    if(ctr>=REJECT_AFTER_MESSAGES||!wireguard_decrypt_packet(plain,b+16,n-16,ctr,k)||!wireguard_check_replay(k,ctr))return;
    k->last_rx=now;keypair_update(w,k);p->attempts=0;
    if(n>=52){
        size_t actual=be16(plain+2);
        if(actual<=n-32&&legacy_flow_allow_acl(&p->flows,plain,actual,0,now,m->map)&&checksum(plain,(plain[0]&15)*4)==0){
            if(!legacy_tun_send(m->tun,plain,actual)){m->rx++;p->last_use=now;}
        }else m->drop++;
    }
    crypto_zero(plain,sizeof(plain));flush_queue(m,p);
}
static void close_mesh(Mesh*m){
    if(m->tun>=0){for(unsigned i=1;i<m->count;i++)if(m->peers[i].route_added)legacy_route_host(m->iface,m->peers[i].ip,0);close(m->tun);}
    for(unsigned i=0;i<m->regions;i++)legacy_derp_close(m->relays[i].d);
    if(m->dev){crypto_zero(m->dev,sizeof(*m->dev));free(m->dev);}
    free(m->custom_ca);crypto_zero(m,sizeof(*m));free(m);
}
int legacy_mesh_run(const cJSON *map,const uint8_t *priv,int (*set_region)(void*,int),int (*pump)(void*),void *ctx){
    Mesh*m=calloc(1,sizeof(*m));if(!m)return -1;m->map=map;m->tun=-1;m->dev=calloc(1,sizeof(*m->dev));int rc=-1;
    if(!m->dev||load_map(m,priv)||load_ca(m))goto done;
    if(set_region&&set_region(ctx,m->home)){puts("Failed to publish home DERP; refusing mesh.");goto done;}
    if(!connect_region(m,m->home,1)){puts("Home DERP failed; reconnecting shortly.");rc=LEGACY_MESH_REFRESH;goto done;}
    m->tun=legacy_utun_open(m->local,m->peers[0].ip,m->iface,sizeof(m->iface));if(m->tun<0)goto done;
    if(m->tun>=FD_SETSIZE)goto done;m->peers[0].route_added=1;
    unsigned routed=1;
    for(unsigned i=1;i<m->count;i++){Peer*p=&m->peers[i];if(!legacy_route_host(m->iface,p->ip,1)){p->route_added=1;routed++;}
        else printf("Skipped %s: could not safely add /32 route.\n",p->ip);}
    printf("Inbound policy: %d legacy rules, %d named filter entries. Unmatched inbound traffic denied.\n",cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"PacketFilter")),cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"PacketFilters")));
    printf("MESH READY: %s, %u/%u peer IPv4 routes. ACL-filtered inbound and outbound TCP/UDP/ICMP. Ctrl-C stops.\n",m->iface,routed,m->count);fflush(stdout);
    uint32_t laststats=wireguard_sys_now();rc=0;
    while(!legacy_mesh_stopping){
        if(pump&&pump(ctx)){puts("Control map changed/disconnected; refreshing mesh.");rc=LEGACY_MESH_REFRESH;break;}
        Relay*home=relay_slot(m,m->home);
        if(!home||!home->d||legacy_derp_failed(home->d)){puts("Home DERP disconnected; refreshing mesh.");rc=LEGACY_MESH_REFRESH;break;}
        fd_set readfds;FD_ZERO(&readfds);FD_SET(m->tun,&readfds);int maxfd=m->tun;int pending=0;
        for(unsigned i=0;i<m->regions;i++)if(m->relays[i].d&&!legacy_derp_failed(m->relays[i].d)){
            int fd=legacy_derp_fd(m->relays[i].d);if(fd<0||fd>=FD_SETSIZE){rc=-1;goto done;}FD_SET(fd,&readfds);if(fd>maxfd)maxfd=fd;
            pending|=legacy_derp_pending(m->relays[i].d);}
        struct timeval tv={0,pending?0:250000};
        int r=select(maxfd+1,&readfds,NULL,NULL,&tv);if(r<0){if(errno==EINTR)continue;rc=-1;break;}
        uint32_t now=wireguard_sys_now();
        if(FD_ISSET(m->tun,&readfds)){
            uint8_t pkt[1280];int n=legacy_tun_recv(m->tun,pkt,sizeof(pkt));
            Peer*p=n>=20?by_ip(m,pkt+16):NULL;
            if(p&&legacy_flow_allow_acl(&p->flows,pkt,n,1,now,m->map)){p->last_use=now;if(tx_data(m,p,pkt,n)){queue(p,pkt,n);initiate(m,p,now);}}
            else if(n>0)m->drop++;
        }
        for(unsigned i=0;i<m->regions;i++){Relay*r=&m->relays[i];if(!r->d||legacy_derp_failed(r->d))continue;
            int fd=legacy_derp_fd(r->d);if(!FD_ISSET(fd,&readfds)&&!legacy_derp_pending(r->d))continue;
            uint8_t key[32],b[2048];int n=legacy_derp_recv_from(r->d,key,b,sizeof(b),2000);
            Peer*p=n>0?by_key(m,key):NULL;if(p)process_rx(m,r,p,b,n);
        }
        for(unsigned i=0;i<m->count;i++){
            Peer*p=&m->peers[i];if(!p->route_added)continue;
            struct wireguard_keypair*k=wg_peer_tx_keypair(p->wg);
            if(p->queued){if(wg_peer_can_send(p->wg))flush_queue(m,p);else initiate(m,p,now);}
            if(k&&wg_peer_can_send(p->wg)&&p->last_use&&(uint32_t)(now-p->last_use)<120000){
                if(wireguard_expired(k->keypair_millis,110))initiate(m,p,now);
                if((uint32_t)(now-p->last_tx)>=25000)tx_data(m,p,NULL,0);
            }
        }
        if((uint32_t)(now-laststats)>=30000){printf("Mesh traffic: TX=%lu RX=%lu drop=%lu.\n",(unsigned long)m->tx,(unsigned long)m->rx,(unsigned long)m->drop);fflush(stdout);laststats=now;}
    }
done:printf("Mesh down: TX=%lu RX=%lu.\n",(unsigned long)m->tx,(unsigned long)m->rx);close_mesh(m);return rc;
}
