#define _POSIX_C_SOURCE 200809L
#include "legacy_mesh.h"
#include "peer_report.h"
#include "legacy_derp.h"
#include "legacy_disco.h"
#include "legacy_direct.h"
#include "esp_random.h"
#include "legacy_tun.h"
#include "legacy_ipv6.h"
#include "legacy_dns.h"
#include "legacy_route_runtime.h"
#include <net/if.h>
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
    char ip6[INET6_ADDRSTRLEN];int route6;LegacyIPv6FlowTable flows6;
    LegacyFlowTable flows;struct wireguard_peer *wg;
    uint8_t queue[QMAX][1280];uint16_t qlen[QMAX];unsigned queued;
    uint32_t attempted,last_tx,last_use,last_disco;unsigned attempts;
    uint8_t disco[32];int have_disco;
    LegacyEndpoints candidates;const cJSON *map_node,*map_endpoints;
    uint8_t probe_tx[LEGACY_ENDPOINTS][12];uint32_t probe_time[LEGACY_ENDPOINTS];
    struct sockaddr_in direct;uint32_t direct_at,direct_rtt,last_probe,last_cmm,last_udp_ping;
    uint8_t gui_tx[12];uint32_t gui_token,gui_start;
    unsigned next_candidate;
} Peer;
typedef struct{int id;LegacyDerp *d;uint32_t attempted;} Relay;
typedef struct{
    struct wireguard_device *dev;const cJSON *map;
    Peer peers[MAX_PEERS];unsigned count;
    Relay relays[MAX_REGIONS];unsigned regions;int home;
    unsigned char *custom_ca;const unsigned char *ca;size_t ca_len;
    const char *ca_file;char local[16],iface[32];uint8_t local_addr[4];
    char local6[INET6_ADDRSTRLEN];uint8_t local_addr6[16];
    LegacyDNS *dns;legacy_routeplan plan;legacy_rp_txn txn;int exit_active;
    const LegacyMeshOptions *opts;int tun,udp;uint32_t tx,rx,drop;
    LegacyEndpoints endpoints,next_endpoints;LegacyDiscovery discovery;uint32_t discovered,refresh_started;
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
static int node6(const cJSON *node,char out[INET6_ADDRSTRLEN],uint8_t b[16]){
    const cJSON *v=NULL;
    static const uint8_t prefix[]={0xfd,0x7a,0x11,0x5c,0xa1,0xe0};
    cJSON_ArrayForEach(v,cJSON_GetObjectItemCaseSensitive(node,"Addresses")){
        const char *s=cJSON_GetStringValue(v);const char *slash=s?strchr(s,'/'):NULL;
        if(!slash||strcmp(slash,"/128")||slash-s>=INET6_ADDRSTRLEN)continue;
        memcpy(out,s,slash-s);out[slash-s]=0;
        if(legacy_ipv6_node_addr(out,b)&&!memcmp(b,prefix,sizeof(prefix)))return 1;
    }out[0]=0;return 0;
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
    if(m->exit_active)return NULL;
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
    node6(node,m->local6,m->local_addr6);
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
        x->map_endpoints=cJSON_GetObjectItemCaseSensitive(p,"Endpoints");const cJSON *ep=NULL;cJSON_ArrayForEach(ep,x->map_endpoints){struct sockaddr_in sa;if(!legacy_endpoint_parse(cJSON_GetStringValue(ep),&sa))legacy_endpoint_add(&x->candidates,&sa);}
        if(m->local6[0]&&node6(p,x->ip6,x->flows6.remote)){
            int dup=!memcmp(x->flows6.remote,m->local_addr6,16);
            for(unsigned j=0;j<m->count;j++)if(m->peers[j].ip6[0]&&!memcmp(x->flows6.remote,m->peers[j].flows6.remote,16))dup=1;
            if(dup)x->ip6[0]=0;else memcpy(x->flows6.local,m->local_addr6,16);
        }
        x->map_node=p;x->region=reg;memcpy(x->flows.local,m->local_addr,4);memcpy(x->flows.remote,x->addr,4);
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
static Peer *by_ip6(Mesh*m,const uint8_t ip[16]){
    for(unsigned i=0;i<m->count;i++)if(m->peers[i].route6&&!memcmp(ip,m->peers[i].flows6.remote,16))return &m->peers[i];
    return NULL;
}
static Peer *route_peer(Mesh*m,const uint8_t ip[4],int *exit){
    *exit=0;Peer*p=by_ip(m,ip);if(p)return p;
    uint32_t a;memcpy(&a,ip,4);
    const legacy_rp_route *r=legacy_routeplan_lookup(&m->plan,ntohl(a));uint8_t key[32];
    if(!r||r->kind==LEGACY_RP_BYPASS||parse_key(r->peer_key,key))return NULL;
    *exit=r->kind==LEGACY_RP_EXIT;return by_key(m,key);
}
static int udp_send(Mesh*m,const struct sockaddr_in*a,const void*b,size_t n){
    return m->udp<0||sendto(m->udp,b,n,0,(const struct sockaddr*)a,sizeof(*a))!=(ssize_t)n?-1:0;
}
static int direct_ready(Peer*p,uint32_t now){
    return p->direct_at&&(uint32_t)(now-p->direct_at)<15000;
}
static int send_peer(Mesh*m,Peer*p,const void*b,size_t n){
    uint32_t now=wireguard_sys_now();
    if(direct_ready(p,now)&&!udp_send(m,&p->direct,b,n))return 0;
    LegacyDerp*d=connect_region(m,p->region,p->region==m->home);
    return d?legacy_derp_send_to(d,p->wg->public_key,b,n):-1;
}
static int candidate(Peer*p,const struct sockaddr_in*a){
    for(unsigned j=0;j<p->candidates.count;j++)if(legacy_endpoint_equal(a,&p->candidates.addr[j]))return (int)j;
    int i=legacy_endpoint_add(&p->candidates,a);if(i>=0||!legacy_endpoint_valid(a))return i;
    /* Do not let stale maps fill the table forever. Preserve the active endpoint. */
    for(unsigned j=0;j<LEGACY_ENDPOINTS;j++){unsigned k=(p->next_candidate+j)%LEGACY_ENDPOINTS;
        if(p->direct_at&&legacy_endpoint_equal(&p->direct,&p->candidates.addr[k]))continue;
        p->candidates.addr[k]=*a;p->probe_time[k]=0;return (int)k;}return -1;
}
static void probe(Mesh*m,Peer*p,unsigned idx,uint32_t now){
    if(m->udp<0||!p->have_disco||idx>=p->candidates.count)return;
    if(p->probe_time[idx]&&(uint32_t)(now-p->probe_time[idx])<1500)return;
    uint8_t plain[46]={1,0},b[124];esp_fill_random(plain+2,12);
    memcpy(p->probe_tx[idx],plain+2,12);memcpy(plain+14,m->dev->public_key,32);
    int n=legacy_disco_seal(m->disco_private,p->disco,plain,sizeof(plain),b,sizeof(b));
    if(n>0&&!udp_send(m,&p->candidates.addr[idx],b,n))p->probe_time[idx]=now?now:1;
}
static void call_me_maybe(Mesh*m,Peer*p,uint32_t now){
    if(m->udp<0||!p->have_disco||!m->endpoints.count)return;
    if(p->last_cmm&&(uint32_t)(now-p->last_cmm)<30000)return;
    p->last_cmm=now?now:1;
    uint8_t plain[2+18*LEGACY_ENDPOINTS]={3,0},b[80+18*LEGACY_ENDPOINTS];
    for(unsigned i=0;i<m->endpoints.count;i++)legacy_endpoint_encode(plain+2+18*i,&m->endpoints.addr[i]);
    int len=legacy_disco_seal(m->disco_private,p->disco,plain,2+18*m->endpoints.count,b,sizeof(b));
    LegacyDerp*d=connect_region(m,p->region,p->region==m->home);
    if(d&&len>0)legacy_derp_send_to(d,p->wg->public_key,b,len);
}
static void direct_tick(Mesh*m,Peer*p,uint32_t now){
    if(m->udp<0||!p->have_disco)return;
    if(p->direct_at&&!direct_ready(p,now)){p->direct_at=0;printf("Direct UDP path expired: %s; DERP fallback.\n",p->ip);fflush(stdout);}
    int active=p->last_use&&(uint32_t)(now-p->last_use)<120000;
    if(!active&&!direct_ready(p,now))return;
    if(p->last_probe&&(uint32_t)(now-p->last_probe)<1000)return;
    p->last_probe=now?now:1;
    const cJSON* updated=cJSON_GetObjectItemCaseSensitive(p->map_node,"Endpoints");
    if(updated!=p->map_endpoints){p->map_endpoints=updated;const cJSON *ep=NULL;
        cJSON_ArrayForEach(ep,updated){struct sockaddr_in e;if(!legacy_endpoint_parse(cJSON_GetStringValue(ep),&e))candidate(p,&e);}
    }
    if(p->candidates.count){unsigned i=p->next_candidate++%p->candidates.count;probe(m,p,i,now);}
    if(direct_ready(p,now))for(unsigned i=0;i<p->candidates.count;i++)if(legacy_endpoint_equal(&p->direct,&p->candidates.addr[i])){probe(m,p,i,now);break;}
    if(p->last_use&&(uint32_t)(now-p->last_use)<120000&&!direct_ready(p,now))call_me_maybe(m,p,now);
}
static const char *text_field(const cJSON *o,const char *k){
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o,k));
}
static void label_copy(char *out,const char *s,int short_name){
    if(!s)return;
    size_t n=short_name?strcspn(s,"."):strlen(s);
    if(n>63){n=63;while(n && ((unsigned char)s[n]&192)==128)n--;}
    for(size_t i=0;i<n;i++){
        unsigned char c=s[i];
        out[i]=(c<32||c=='"'||c=='\\'||c==127)?' ':c;
    }
    out[n]=0;
}
static void describe_node(const Mesh *m,const cJSON *node,LTReport *out){
    const cJSON *user=cJSON_GetObjectItemCaseSensitive(node,"User"),*profile;
    const char *name=text_field(node,"Name");
    if(name&&*name)label_copy(out->host,name,1);
    else label_copy(out->host,text_field(cJSON_GetObjectItemCaseSensitive(node,"Hostinfo"),"Hostname"),0);
    cJSON_ArrayForEach(profile,cJSON_GetObjectItemCaseSensitive(m->map,"UserProfiles")){
        const cJSON *id=cJSON_GetObjectItemCaseSensitive(profile,"ID");
        if(!id||!user||!cJSON_Compare(id,user,1))continue;
        const char *owner=text_field(profile,"DisplayName");
        label_copy(out->owner,owner&&*owner?owner:text_field(profile,"LoginName"),0);break;
    }
    const cJSON *online=cJSON_GetObjectItemCaseSensitive(node,"Online");
    out->online=cJSON_IsTrue(online)?1:cJSON_IsFalse(online)?2:0;
    for(unsigned j=0;j<m->count;j++)if(!memcmp(m->peers[j].addr,out->ip,4))
        out->can_ping=m->peers[j].have_disco && m->peers[j].route_added;
}
static void report_peer(const LTReport *r){
    ssize_t n;
    do{n=write(3,r,sizeof(*r));}while(n<0&&errno==EINTR);
}
int legacy_presence_changed;
static void publish_map(Mesh *m){
    legacy_presence_changed=0;
    const cJSON *p,*a;
    unsigned count=0;
    for(int k=0;k<2;k++){
        cJSON_ArrayForEach(p,cJSON_GetObjectItemCaseSensitive(m->map,k?"PeersChanged":"Peers")){
            LTReport out={0};char ip[16];
            cJSON_ArrayForEach(a,cJSON_GetObjectItemCaseSensitive(p,"Addresses"))
                if(!addr(cJSON_GetStringValue(a),ip,out.ip))break;
            if(!a||!memcmp(out.ip,m->local_addr,4))continue;
            describe_node(m,p,&out);report_peer(&out);
            if(++count==256)return;
        }
    }
}
static void ping_request(Mesh*m){
    LTProbe q;
    if(read(0,&q,sizeof q)!=sizeof q||!q.token)return;
    for(unsigned i=0;i<m->count;i++){
        Peer*p=&m->peers[i];
        if(memcmp(q.ip,p->addr,4)||!p->route_added||!p->have_disco)continue;
        uint8_t plain[46]={1,0},packet[124];
        esp_fill_random(plain+2,12);memcpy(plain+14,m->dev->public_key,32);
        int n=legacy_disco_seal(m->disco_private,p->disco,plain,sizeof plain,packet,sizeof packet);
        p->gui_token=0;
        uint32_t start=wireguard_sys_now();
        if(n>0&&!send_peer(m,p,packet,n)){
            memcpy(p->gui_tx,plain+2,12);p->gui_token=q.token;p->gui_start=start;return;
        }
        break;
    }
    LTReport failed={.token=q.token,.result=3};report_peer(&failed);
}
static void process_disco(Mesh*m,Relay*r,Peer*p,const struct sockaddr_in*from,const uint8_t*b,size_t n){
    uint8_t plain[2048];int len=legacy_disco_open(m->disco_private,p->disco,b,n,plain,sizeof(plain));
    if(len<2||plain[1]!=0)return;
    uint32_t now=wireguard_sys_now();
    if(len>=32 && plain[0]==2 && p->gui_token && (uint32_t)(now-p->gui_start)<6000 &&
       crypto_equal(plain+2,p->gui_tx,12)){
        LTReport reply={.token=p->gui_token,.ms=now-p->gui_start,.result=r?2:1};
        p->gui_token=0;report_peer(&reply);
    }
    if(legacy_disco_valid_ping(plain,len,p->wg->public_key)){
        if(r){
            if(!p->last_disco||(uint32_t)(now-p->last_disco)>=100){
                uint8_t pong[110];int count=legacy_disco_pong(m->disco_private,p->disco,p->wg->public_key,(uint16_t)r->id,b,n,pong,sizeof(pong));
                if(count>0&&!legacy_derp_send_to(r->d,p->wg->public_key,pong,count)){p->last_disco=now;printf("DISCO ping replied: %s via DERP %d.\n",p->ip,r->id);fflush(stdout);}
            }
        }else if(from&&(!p->last_udp_ping||(uint32_t)(now-p->last_udp_ping)>=100)){
            uint8_t reply[32]={2,0},encoded[110];memcpy(reply+2,plain+2,12);legacy_endpoint_encode(reply+14,from);
            int count=legacy_disco_seal(m->disco_private,p->disco,reply,sizeof(reply),encoded,sizeof(encoded));
            p->last_udp_ping=now?now:1;if(count>0)udp_send(m,from,encoded,count);
            int idx=candidate(p,from);if(idx>=0&&(!direct_ready(p,now)||!legacy_endpoint_equal(from,&p->direct)))probe(m,p,(unsigned)idx,now);
        }
    }else if(!r&&from&&plain[0]==2&&len>=32){
        for(unsigned i=0;i<p->candidates.count;i++)if(p->probe_time[i]&&(uint32_t)(now-p->probe_time[i])<5000&&
            legacy_endpoint_equal(from,&p->candidates.addr[i])&&crypto_equal(plain+2,p->probe_tx[i],12)){
            uint32_t rtt=now-p->probe_time[i];p->probe_time[i]=0;
            int new_path=!direct_ready(p,now)||!legacy_endpoint_equal(from,&p->direct);
            if(!new_path||!direct_ready(p,now)||rtt+20<p->direct_rtt){p->direct=*from;p->direct_at=now?now:1;p->direct_rtt=rtt;
                if(new_path){printf("Authenticated direct UDP ready: %s via %s:%u.\n",p->ip,inet_ntoa(from->sin_addr),ntohs(from->sin_port));fflush(stdout);}}
            break;
        }
    }else if(r&&plain[0]==3&&len>2&&(len-2)%18==0){
        /* CallMeMaybe is only accepted through authenticated DERP sender identity. */
        for(int i=2;i+18<=len;i+=18){struct sockaddr_in ep;if(!legacy_endpoint_wire(plain+i,&ep)){
            int idx=candidate(p,&ep);if(idx>=0)probe(m,p,(unsigned)idx,now);}}
        p->last_use=now?now:1;
    }
    crypto_zero(plain,sizeof(plain));
}
static int tx_data(Mesh*m,Peer*p,const uint8_t*packet,size_t n){
    struct wireguard_keypair *k=wg_peer_tx_keypair(p->wg);if(!k||!wg_peer_can_send(p->wg)||n>1280)return -1;
    uint8_t b[1312]={0};size_t padded=(n+15)&~(size_t)15;b[0]=4;U32TO8_LITTLE(b+4,k->remote_index);
    uint64_t ctr=k->sending_counter++;U64TO8_LITTLE(b+8,ctr);if(n)memcpy(b+16,packet,n);
    wireguard_aead_encrypt(b+16,b+16,padded,NULL,0,ctr,k->sending_key);
    if(send_peer(m,p,b,padded+32))return -1;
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
    /* A valid DISCO path isn't enough if WireGuard initiation times out. */
    if(p->attempts&&direct_ready(p,now))p->direct_at=0;
    p->attempted=now;p->attempts++;
    struct message_handshake_initiation init;
    if(wireguard_create_handshake_initiation(m->dev,p->wg,&init))send_peer(m,p,&init,sizeof(init));
}
static void process_rx(Mesh*m,Relay*r,Peer*p,const struct sockaddr_in*from,uint8_t*b,size_t n){
    int t=wireguard_get_message_type(b,n);struct wireguard_peer*w=p->wg;uint32_t now=wireguard_sys_now();
    if(p->have_disco&&n>=6&&!memcmp(b,"TS\xf0\x9f\x92\xac",6)){
        process_disco(m,r,p,from,b,n);return;
    }
    if(t==MESSAGE_HANDSHAKE_RESPONSE&&U8TO32_LITTLE(b+8)==w->handshake.local_index&&wireguard_check_mac1(m->dev,b,n-32,b+n-32)&&
       wireguard_process_handshake_response(m->dev,w,(struct message_handshake_response*)b)){
        wireguard_start_session(w,true);p->attempts=0;p->attempted=0;printf("WireGuard session ready: %s\n",p->ip);fflush(stdout);flush_queue(m,p);return;
    }
    if(t==MESSAGE_COOKIE_REPLY&&U8TO32_LITTLE(b+4)==w->handshake.local_index){wireguard_process_cookie_message(m->dev,w,(struct message_cookie_reply*)b);p->attempted=0;return;}
    if(t==MESSAGE_HANDSHAKE_INITIATION&&wireguard_check_mac1(m->dev,b,n-32,b+n-32)){
        struct wireguard_peer *found=wireguard_process_initiation_message(m->dev,(struct message_handshake_initiation*)b);
        if(found==w){struct message_handshake_response msg;if(wireguard_create_handshake_response(m->dev,w,&msg)){
            wireguard_start_session(w,false);if(r)legacy_derp_send_to(r->d,w->public_key,&msg,sizeof(msg));else udp_send(m,from,&msg,sizeof(msg));printf("Inbound WireGuard handshake accepted: %s\n",p->ip);fflush(stdout);}}
        return;
    }
    if(t!=MESSAGE_TRANSPORT_DATA)return;
    struct wireguard_keypair*k=get_peer_keypair_for_idx(w,U8TO32_LITTLE(b+4));
    if(!k||!k->valid||!k->receiving_valid||wireguard_expired(k->keypair_millis,REJECT_AFTER_TIME))return;
    uint64_t ctr=U8TO64_LITTLE(b+8);uint8_t plain[2048];
    if(ctr>=REJECT_AFTER_MESSAGES||!wireguard_decrypt_packet(plain,b+16,n-16,ctr,k)||!wireguard_check_replay(k,ctr))return;
    k->last_rx=now;keypair_update(w,k);p->attempts=0;
    if(n>=52){
        size_t actual=0;int allowed=0;
        if((plain[0]>>4)==6){
            actual=legacy_ipv6_packet_length(plain,n-32,1);
            allowed=p->route6&&actual&&legacy_ipv6_flow_allow(&p->flows6,plain,actual,0,now,m->map);
        }else if((plain[0]>>4)==4){
            actual=be16(plain+2);int via_exit=0;
            if(actual>=20&&actual<=n-32&&route_peer(m,plain+12,&via_exit)==p){
                memcpy(p->flows.remote,plain+12,4);
                allowed=legacy_flow_allow_acl(&p->flows,plain,actual,0,now,via_exit?NULL:m->map)&&checksum(plain,(plain[0]&15)*4)==0;
            }
        }
        if(allowed){if(!legacy_tun_send_any(m->tun,plain,actual)){m->rx++;p->last_use=now;}}
        else m->drop++;
    }
    crypto_zero(plain,sizeof(plain));flush_queue(m,p);
}
static void receive_udp(Mesh*m){
    struct sockaddr_in from;socklen_t sl=sizeof(from);uint8_t b[2048];
    ssize_t n=recvfrom(m->udp,b,sizeof(b),0,(struct sockaddr*)&from,&sl);
    if(n<6||!legacy_endpoint_valid(&from))return;
    if(m->refresh_started&&legacy_discovery_receive(&m->next_endpoints,&m->discovery,&from,b,n))return;
    uint32_t now=wireguard_sys_now();
    if(n>=80&&!memcmp(b,"TS\xf0\x9f\x92\xac",6)){
        for(unsigned i=0;i<m->count;i++){Peer*p=&m->peers[i];
            if(p->route_added&&p->have_disco&&crypto_equal(b+6,p->disco,32))process_disco(m,NULL,p,&from,b,n);}
        return;
    }
    for(unsigned i=0;i<m->count;i++){Peer*p=&m->peers[i];
        if(p->route_added&&direct_ready(p,now)&&legacy_endpoint_equal(&from,&p->direct)){
            int type=wireguard_get_message_type(b,n);
            if(type==MESSAGE_TRANSPORT_DATA&&!get_peer_keypair_for_idx(p->wg,U8TO32_LITTLE(b+4)))continue;
            if(type==MESSAGE_HANDSHAKE_RESPONSE&&p->wg->handshake.local_index!=U8TO32_LITTLE(b+8))continue;
            process_rx(m,NULL,p,&from,b,n);return;}
    }
}
static const legacy_rp_ops route_ops={legacy_route_add_checked,legacy_route_remove_checked,NULL};
static void setup_ipv6(Mesh*m){
    if(!m->local6[0]){puts("No usable local Tailnet IPv6.");return;}
    int first=1;
    for(unsigned i=0;i<m->count;i++){
        Peer*p=&m->peers[i];if(!p->route_added||!p->ip6[0])continue;
        if(first){if(legacy_ipv6_utun_config(m->iface,m->local6,p->ip6)){puts("IPv6 utun configuration unavailable.");return;}first=0;p->route6=1;}
        else if(!legacy_ipv6_route_host(m->iface,p->ip6,1))p->route6=2;
        if(p->route6)printf("IPv6 peer route installed: %s.\n",p->ip6);
    }
}
static int setup_routes(Mesh*m,const legacy_prefix4 *local,size_t nlocal,int global6){
    if(!m->opts->accept_routes&&!m->opts->exit_node)return 0;
    legacy_rp_route bypass[MAX_REGIONS+1];size_t nb=0;
    int need_exit=m->opts->exit_node!=NULL;
    if(need_exit&&global6){puts("IPv4 exit refused: physical global IPv6 detected.");return -1;}
    // Preconnect every relay before installing any extended route; after exit
    // installation no new relay connection is permitted until full teardown.
    for(unsigned i=0;i<m->regions;i++){
        Relay*r=&m->relays[i];if(!connect_region(m,r->id,r->id==m->home)){puts("Route preflight: relay unavailable.");return -1;}
        if(legacy_route_socket_bypass(legacy_derp_fd(r->d),&bypass[nb++]))return -1;
    }
    if(legacy_route_socket_bypass(m->opts->control_fd,&bypass[nb++]))return -1;
    cJSON *snapshot=cJSON_CreateObject(),*peers=cJSON_CreateArray();
    if(!snapshot||!peers){cJSON_Delete(snapshot);cJSON_Delete(peers);return -1;}
    cJSON_AddItemToObject(snapshot,"Peers",peers);
    cJSON *node=cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(m->map,"Node"),1);
    if(!node){cJSON_Delete(snapshot);return -1;}cJSON_AddItemToObject(snapshot,"Node",node);
    for(unsigned i=0;i<m->count;i++)if(m->peers[i].route_added){
        cJSON *p=cJSON_Duplicate(m->peers[i].map_node,1);if(!p){cJSON_Delete(snapshot);return -1;}cJSON_AddItemToArray(peers,p);
    }
    legacy_rp_options opts={.accept_routes=m->opts->accept_routes,.exit_node=m->opts->exit_node,
        .tunnel_ifindex=if_nametoindex(m->iface),.local=local,.nlocal=nlocal,
        .bypass=bypass,.nbypass=nb,.underlay_complete=need_exit};
    int rc=legacy_routeplan_build(snapshot,&opts,&m->plan);cJSON_Delete(snapshot);
    if(rc){puts("Extended routes refused: invalid/overlapping map or underlay.");return -1;}
    legacy_routeplan *install=calloc(1,sizeof(*install));if(!install)return -1;
    for(size_t i=0;i<m->plan.n;i++){
        legacy_rp_route *r=&m->plan.routes[i];
        if(r->kind==LEGACY_RP_PEER)continue;
        if(r->kind==LEGACY_RP_BYPASS){legacy_rp_route existing;
            if(!legacy_route_lookup_ipv4(r->prefix.ip,&existing)&&existing.prefix.bits==32&&existing.ifindex==r->ifindex&&existing.gateway==r->gateway)continue;
            if(!need_exit)continue; // Subnet planner already rejects bypass overlaps.
        }
        install->routes[install->n++]=*r;
    }
    rc=legacy_routeplan_install(install,&route_ops,&m->txn);free(install);
    if(rc){puts("Extended route installation failed; rollback attempted.");return -1;}
    if(need_exit)for(size_t i=0;i<nb;i++){
        legacy_rp_route r;
        if(legacy_route_lookup_ipv4(bypass[i].prefix.ip,&r)||r.prefix.bits!=32||r.ifindex!=bypass[i].ifindex||r.gateway!=bypass[i].gateway){
            puts("Exit underlay route verification failed.");return -1;
        }
    }
    m->exit_active=1;printf("Extended routes ready: %lu new routes.\n",(unsigned long)m->txn.installed.n);return 0;
}
static int close_mesh(Mesh*m){
    legacy_dns_stop(m->dns);
    int cleanup=legacy_routeplan_cleanup(&route_ops,&m->txn);
    if(cleanup)puts("WARNING: route cleanup incomplete; automatic reconnect disabled.");
    if(m->udp>=0)close(m->udp);
    if(m->tun>=0){for(unsigned i=0;i<m->count;i++)if(m->peers[i].route6==2)legacy_ipv6_route_host(m->iface,m->peers[i].ip6,0);for(unsigned i=1;i<m->count;i++)if(m->peers[i].route_added)legacy_route_host(m->iface,m->peers[i].ip,0);close(m->tun);}
    for(unsigned i=0;i<m->regions;i++)legacy_derp_close(m->relays[i].d);
    if(m->dev){crypto_zero(m->dev,sizeof(*m->dev));free(m->dev);}
    free(m->custom_ca);crypto_zero(m,sizeof(*m));free(m);return cleanup;
}
int legacy_mesh_run(const cJSON *map,const uint8_t *priv,int (*set_region)(void*,int,const LegacyEndpoints*),int (*pump)(void*),void *ctx,const LegacyMeshOptions *opts){
    Mesh*m=calloc(1,sizeof(*m));if(!m)return -1;m->map=map;m->opts=opts;m->tun=-1;m->udp=-1;m->dev=calloc(1,sizeof(*m->dev));int rc=-1;
    if(!m->dev||load_map(m,priv)||load_ca(m))goto done;
    legacy_prefix4 local[LEGACY_RP_MAX];size_t nlocal=0;int global6=0;
    if((opts->accept_routes||opts->exit_node)&&legacy_route_local_prefixes(local,LEGACY_RP_MAX,&nlocal,&global6))goto done;
    if(!opts->derp_only&&!opts->exit_node&&!opts->accept_routes)m->udp=legacy_direct_open();if(m->udp>=0)legacy_direct_discover(m->udp,map,&m->endpoints,&m->discovery);
    if(set_region&&set_region(ctx,m->home,&m->endpoints)){puts("Failed to publish home DERP; refusing mesh.");goto done;}
    if(!connect_region(m,m->home,1)){puts("Home DERP failed; reconnecting shortly.");rc=LEGACY_MESH_REFRESH;goto done;}
    m->tun=legacy_utun_open(m->local,m->peers[0].ip,m->iface,sizeof(m->iface));if(m->tun<0)goto done;
    if(m->tun>=FD_SETSIZE)goto done;m->peers[0].route_added=1;
    printf("Peer route installed: %s.\n",m->peers[0].ip);
    unsigned routed=1;
    for(unsigned i=1;i<m->count;i++){Peer*p=&m->peers[i];if(!legacy_route_host(m->iface,p->ip,1)){p->route_added=1;routed++;printf("Peer route installed: %s.\n",p->ip);}
        else printf("Skipped %s: could not safely add /32 route.\n",p->ip);}
    if(opts->ipv6)setup_ipv6(m);
    if(setup_routes(m,local,nlocal,global6))goto done;
    m->dns=legacy_dns_start(map,opts->magic_dns);
    printf("Inbound policy: %d legacy rules, %d named filter entries. Unmatched inbound traffic denied.\n",cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"PacketFilter")),cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(map,"PacketFilters")));
    int supervised=getenv("LEGACYTAIL_REPORTS")!=NULL;
    if(supervised)publish_map(m);
    printf("MESH READY: %s, %u/%u peer IPv4 routes. ACL-filtered inbound and outbound TCP/UDP/ICMP. Ctrl-C stops.\n",m->iface,routed,m->count);fflush(stdout);
    uint32_t laststats=wireguard_sys_now(),last_underlay=laststats;m->discovered=laststats;rc=0;
    while(!legacy_mesh_stopping){
        if(supervised){if(legacy_presence_changed)publish_map(m);ping_request(m);}
        if(pump&&pump(ctx)){puts("Control map changed/disconnected; refreshing mesh.");rc=LEGACY_MESH_REFRESH;break;}
        Relay*home=relay_slot(m,m->home);
        if(!home||!home->d||legacy_derp_failed(home->d)){puts("Home DERP disconnected; refreshing mesh.");rc=LEGACY_MESH_REFRESH;break;}
        if(m->exit_active){int bad=0;for(unsigned i=0;i<m->regions;i++)if(!m->relays[i].d||legacy_derp_failed(m->relays[i].d))bad=1;
            if(bad){rc=LEGACY_MESH_REFRESH;break;}}
        fd_set readfds;FD_ZERO(&readfds);FD_SET(m->tun,&readfds);int maxfd=m->tun;int pending=0;
        if(m->udp>=0){FD_SET(m->udp,&readfds);if(m->udp>maxfd)maxfd=m->udp;}
        for(unsigned i=0;i<m->regions;i++)if(m->relays[i].d&&!legacy_derp_failed(m->relays[i].d)){
            int fd=legacy_derp_fd(m->relays[i].d);if(fd<0||fd>=FD_SETSIZE){rc=-1;goto done;}FD_SET(fd,&readfds);if(fd>maxfd)maxfd=fd;
            pending|=legacy_derp_pending(m->relays[i].d);}
        int dnsfd=m->dns?legacy_dns_fd(m->dns):-1;
        if(dnsfd>=0&&dnsfd<FD_SETSIZE){FD_SET(dnsfd,&readfds);if(dnsfd>maxfd)maxfd=dnsfd;}
        struct timeval tv={0,pending?0:250000};
        int r=select(maxfd+1,&readfds,NULL,NULL,&tv);if(r<0){if(errno==EINTR)continue;rc=-1;break;}
        uint32_t now=wireguard_sys_now();
        if(m->opts->exit_node&&(uint32_t)(now-last_underlay)>=2000){
            last_underlay=now;legacy_prefix4 current[LEGACY_RP_MAX];size_t nc=0;int v6=0;
            if(legacy_route_local_prefixes(current,LEGACY_RP_MAX,&nc,&v6)||v6||nc!=nlocal){puts("Exit underlay changed; stopping.");rc=-1;break;}
            int changed=0;for(size_t i=0;i<nlocal;i++){int found=0;for(size_t j=0;j<nc;j++)if(local[i].ip==current[j].ip&&local[i].bits==current[j].bits)found=1;if(!found)changed=1;}
            for(size_t i=0;i<m->plan.n;i++)if(m->plan.routes[i].kind==LEGACY_RP_BYPASS){
                const legacy_rp_route*b=&m->plan.routes[i];legacy_rp_route r;
                if(legacy_route_lookup_ipv4(b->prefix.ip,&r)||r.prefix.bits!=32||r.ifindex!=b->ifindex||r.gateway!=b->gateway)changed=1;
            }
            if(changed){puts("Exit underlay changed; stopping.");rc=-1;break;}
        }
        if(m->udp>=0&&FD_ISSET(m->udp,&readfds))receive_udp(m);
        if(m->udp>=0&&!m->refresh_started&&(uint32_t)(now-m->discovered)>=30000){
            m->refresh_started=now?now:1;legacy_discovery_start(m->udp,&m->next_endpoints,&m->discovery);
        }
        if(m->refresh_started&&(uint32_t)(now-m->refresh_started)>=1500){
            m->refresh_started=0;m->discovered=now;
            memset(m->discovery.pending,0,sizeof(m->discovery.pending));
            int same=m->endpoints.count==m->next_endpoints.count;
            for(unsigned i=0;same&&i<m->endpoints.count;i++){int found=0;for(unsigned j=0;j<m->next_endpoints.count;j++)if(legacy_endpoint_equal(&m->endpoints.addr[i],&m->next_endpoints.addr[j]))found=1;if(!found)same=0;}
            if(!same){m->endpoints=m->next_endpoints;
                if(set_region&&set_region(ctx,m->home,&m->endpoints)){rc=LEGACY_MESH_REFRESH;break;}
                for(unsigned i=0;i<m->count;i++)m->peers[i].last_cmm=0;
            }
        }
        if(dnsfd>=0&&dnsfd<FD_SETSIZE&&FD_ISSET(dnsfd,&readfds))legacy_dns_handle(m->dns);
        if(FD_ISSET(m->tun,&readfds)){
            uint8_t pkt[1280];int n=legacy_tun_recv_any(m->tun,pkt,sizeof(pkt));int via_exit=0,allowed=0;Peer*p=NULL;
            if(n>=40&&(pkt[0]>>4)==6){p=by_ip6(m,pkt+24);if(p)allowed=legacy_ipv6_flow_allow(&p->flows6,pkt,n,1,now,m->map);}
            else if(n>=20&&(pkt[0]>>4)==4){p=route_peer(m,pkt+16,&via_exit);if(p){memcpy(p->flows.remote,pkt+16,4);allowed=legacy_flow_allow_acl(&p->flows,pkt,n,1,now,m->map);}}
            if(p&&allowed){p->last_use=now;if(tx_data(m,p,pkt,n)){queue(p,pkt,n);initiate(m,p,now);}}
            else if(n>0)m->drop++;
        }
        for(unsigned i=0;i<m->regions;i++){Relay*r=&m->relays[i];if(!r->d||legacy_derp_failed(r->d))continue;
            int fd=legacy_derp_fd(r->d);if(!FD_ISSET(fd,&readfds)&&!legacy_derp_pending(r->d))continue;
            uint8_t key[32],b[2048];int n=legacy_derp_recv_from(r->d,key,b,sizeof(b),2000);
            Peer*p=n>0?by_key(m,key):NULL;if(p)process_rx(m,r,p,NULL,b,n);
        }
        for(unsigned i=0;i<m->count;i++){
            Peer*p=&m->peers[i];if(!p->route_added)continue;
            direct_tick(m,p,now);
            struct wireguard_keypair*k=wg_peer_tx_keypair(p->wg);
            if(p->queued){if(wg_peer_can_send(p->wg))flush_queue(m,p);else initiate(m,p,now);}
            if(k&&wg_peer_can_send(p->wg)&&p->last_use&&(uint32_t)(now-p->last_use)<120000){
                if(wireguard_expired(k->keypair_millis,110))initiate(m,p,now);
                if((uint32_t)(now-p->last_tx)>=25000)tx_data(m,p,NULL,0);
            }
        }
        if((uint32_t)(now-laststats)>=30000){printf("Mesh traffic: TX=%lu RX=%lu drop=%lu.\n",(unsigned long)m->tx,(unsigned long)m->rx,(unsigned long)m->drop);fflush(stdout);laststats=now;}
    }
done:printf("Mesh down: TX=%lu RX=%lu.\n",(unsigned long)m->tx,(unsigned long)m->rx);if(close_mesh(m))rc=-1;return rc;
}
