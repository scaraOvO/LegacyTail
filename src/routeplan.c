#include "legacy_routeplan.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <string.h>

static uint32_t mask(unsigned bits) {return bits ? UINT32_MAX << (32-bits) : 0;}
int legacy_prefix4_parse(const char *s, legacy_prefix4 *p) {
    char ip[16]; const char *slash; unsigned bits=0; struct in_addr a;
    if(!s||!p||!(slash=strchr(s,'/'))||slash==s||(size_t)(slash-s)>=sizeof(ip))return -1;
    memcpy(ip,s,(size_t)(slash-s));ip[slash-s]=0;
    const char *n=slash+1;
    if(!*n||(*n=='0'&&n[1]))return -1;
    for(;*n;n++){if(*n<'0'||*n>'9')return -1; bits=bits*10+(unsigned)(*n-'0');if(bits>32)return -1;}
    if(inet_pton(AF_INET,ip,&a)!=1)return -1;
    p->ip=ntohl(a.s_addr);p->bits=bits;
    return (p->ip&mask(bits))==p->ip?0:-1;
}
int legacy_prefix4_contains(legacy_prefix4 p,uint32_t ip){return p.bits<=32&&(ip&mask(p.bits))==p.ip;}
static int valid(legacy_prefix4 p){return p.bits<=32&&legacy_prefix4_contains(p,p.ip);}
static int overlap(legacy_prefix4 a,legacy_prefix4 b){return legacy_prefix4_contains(a,b.ip)||legacy_prefix4_contains(b,a.ip);}
static int equal(legacy_prefix4 a,legacy_prefix4 b){return a.ip==b.ip&&a.bits==b.bits;}
static int key_ok(const char *s){if(!s||strlen(s)!=72||strncmp(s,"nodekey:",8))return 0;for(s+=8;*s;s++)if(!isxdigit((unsigned char)*s))return 0;return 1;}
static const cJSON *field(const cJSON *j,const char *n){return cJSON_GetObjectItemCaseSensitive(j,n);}
static int parse(const cJSON *j,legacy_prefix4 *p){
    const char *s=cJSON_GetStringValue(j);
    if(!s)return -1;
    /* IPv6 not handled by this planner; only syntactically valid prefixes ignored. */
    if(strchr(s,':')){
        char a[46]; struct in6_addr x; const char *sl=strchr(s,'/'); unsigned n=0;
        if(!sl||sl==s||(size_t)(sl-s)>=sizeof(a)||!sl[1])return -1;
        memcpy(a,s,(size_t)(sl-s));a[sl-s]=0;
        if(inet_pton(AF_INET6,a,&x)!=1)return -1;
        for(sl++;*sl;sl++){if(*sl<'0'||*sl>'9')return -1;n=n*10+(*sl-'0');if(n>128)return -1;}
        return 1;
    }
    return legacy_prefix4_parse(s,p);
}
static int list_has(const cJSON *list,legacy_prefix4 p){
    const cJSON *v;int yes=0;
    if(!cJSON_IsArray(list))return -1;
    cJSON_ArrayForEach(v,list){legacy_prefix4 q;int r=parse(v,&q);if(r<0)return -1;if(!r&&equal(p,q))yes=1;}
    return yes;
}
static int append(legacy_routeplan *plan,legacy_rp_route r){
    for(size_t i=0;i<plan->n;i++){
        const legacy_rp_route *old=&plan->routes[i];
        if(equal(old->prefix,r.prefix)){
            return old->kind==r.kind&&old->ifindex==r.ifindex&&old->gateway==r.gateway&&!strcmp(old->peer_key,r.peer_key)?0:-1;
        }
    }
    if(plan->n==LEGACY_RP_MAX)return -1;
    plan->routes[plan->n++]=r;return 0;
}
static int is_cgnat(legacy_prefix4 p){return overlap(p,(legacy_prefix4){0x64400000u,10});}
static int unsafe_subnet(legacy_prefix4 p){
    static const legacy_prefix4 denied[]={{0,8},{0x7f000000u,8},{0xa9fe0000u,16},{0xe0000000u,3}};
    for(size_t i=0;i<sizeof(denied)/sizeof(*denied);i++)if(overlap(p,denied[i]))return 1;
    return is_cgnat(p);
}
static int local_overlap(const legacy_rp_options *o,legacy_prefix4 p) {
    for(size_t i=0;i<o->nlocal;i++)if(overlap(o->local[i],p))return 1;
    return 0;
}
static int add_peer(legacy_routeplan *plan,const legacy_rp_options *o,legacy_prefix4 p,enum legacy_rp_kind kind,const char *key){
    legacy_rp_route r={0};r.prefix=p;r.ifindex=o->tunnel_ifindex;r.kind=kind;memcpy(r.peer_key,key,73);
    return append(plan,r);
}
int legacy_routeplan_build(const cJSON *map,const legacy_rp_options *o,legacy_routeplan *out){
    legacy_routeplan plan={0};const cJSON *peer,*v;legacy_prefix4 p,selected={0};int exit_seen=0;
    if(!out)return -1;
    memset(out,0,sizeof(*out));
    if(!cJSON_IsObject(map)||!o||!o->tunnel_ifindex||o->nlocal>LEGACY_RP_MAX||o->nbypass>LEGACY_RP_MAX||
       (o->nlocal&&!o->local)||(o->nbypass&&!o->bypass))return -1;
    const cJSON *peers=field(map,"Peers"),*own=field(field(map,"Node"),"Addresses");
    if(!cJSON_IsArray(peers)||!cJSON_IsArray(own)||!cJSON_GetArraySize(own))return -1;
    /* Deltas must be merged by caller, never treated as authoritative snapshots. */
    if(cJSON_GetArraySize(field(map,"PeersChanged"))||cJSON_GetArraySize(field(map,"PeersRemoved"))||
       cJSON_GetArraySize(field(map,"PeersChangedPatch")))return -1;
    cJSON_ArrayForEach(v,own){int rc=parse(v,&p);if(rc<0||(!rc&&(p.bits!=32||!is_cgnat(p))))return -1;}
    for(size_t i=0;i<o->nlocal;i++)if(!valid(o->local[i])||!o->local[i].bits)return -1;
    if(o->exit_node){
        char tmp[19];size_t n=strlen(o->exit_node);
        if(n>15||!n||!o->underlay_complete||!o->nbypass||!o->nlocal)return -1;
        memcpy(tmp,o->exit_node,n);memcpy(tmp+n,"/32",4);
        if(legacy_prefix4_parse(tmp,&selected)||!is_cgnat(selected))return -1;
    }
    for(size_t i=0;i<o->nbypass;i++){
        legacy_rp_route r=o->bypass[i];
        if(r.kind!=LEGACY_RP_BYPASS||r.prefix.bits!=32||!r.ifindex||r.ifindex==o->tunnel_ifindex||r.peer_key[0]||
           unsafe_subnet(r.prefix))return -1;
        if(append(&plan,r))return -1;
    }
    cJSON_ArrayForEach(peer,peers){
        if(!cJSON_IsObject(peer))return -1;
        if(cJSON_IsTrue(field(peer,"Expired")))continue;
        const char *key=cJSON_GetStringValue(field(peer,"Key"));
        const cJSON *addresses=field(peer,"Addresses"),*allowed=field(peer,"AllowedIPs"),*primary=field(peer,"PrimaryRoutes");
        if(!key_ok(key)||!cJSON_IsArray(addresses))return -1;
        if(!allowed||cJSON_IsNull(allowed))allowed=addresses;
        if(!cJSON_IsArray(allowed))return -1;
        if(primary&&!cJSON_IsNull(primary)&&!cJSON_IsArray(primary))return -1;
        int e=0;
        cJSON_ArrayForEach(v,addresses){
            int rc=parse(v,&p);if(rc<0)return -1;if(rc)continue;
            if(p.bits!=32||!is_cgnat(p)||local_overlap(o,p)||list_has(own,p)!=0)return -1;
            int a=list_has(allowed,p);if(a<0)return -1;if(!a)continue;
            if(add_peer(&plan,o,p,LEGACY_RP_PEER,key))return -1;
            if(o->exit_node&&equal(p,selected))e=1;
        }
        if(o->accept_routes&&cJSON_IsArray(primary)){
            cJSON_ArrayForEach(v,primary){
                int rc=parse(v,&p);if(rc<0)return -1;if(rc||!p.bits)continue;
                if(unsafe_subnet(p)||local_overlap(o,p)||list_has(allowed,p)!=1||list_has(addresses,p)!=0)return -1;
                for(size_t i=0;i<o->nbypass;i++)if(overlap(p,o->bypass[i].prefix))return -1;
                if(add_peer(&plan,o,p,LEGACY_RP_SUBNET,key))return -1;
            }
        }
        if(e){
            if(exit_seen++||list_has(allowed,(legacy_prefix4){0,0})!=1)return -1;
            /* Adding defaults last, after bypass routes and explicitly selected peers. */
            if(add_peer(&plan,o,(legacy_prefix4){0,1},LEGACY_RP_EXIT,key)||
               add_peer(&plan,o,(legacy_prefix4){0x80000000u,1},LEGACY_RP_EXIT,key))return -1;
        }
    }
    if(o->exit_node&&!exit_seen)return -1;
    /* Stable partition: bypasses, specific routes, then split defaults. */
    out->n=0;
    for(int pass=0;pass<3;pass++)for(size_t i=0;i<plan.n;i++){
        const legacy_rp_route *r=&plan.routes[i];
        int rank=r->kind==LEGACY_RP_BYPASS?0:r->kind==LEGACY_RP_EXIT?2:1;
        if(rank==pass)out->routes[out->n++]=*r;
    }
    return 0;
}
const legacy_rp_route *legacy_routeplan_lookup(const legacy_routeplan *p,uint32_t ip){
    const legacy_rp_route *best=NULL;
    if(!p||p->n>LEGACY_RP_MAX)return NULL;
    for(size_t i=0;i<p->n;i++)if(legacy_prefix4_contains(p->routes[i].prefix,ip)&&(!best||p->routes[i].prefix.bits>best->prefix.bits))best=&p->routes[i];
    /* Unknown tailnet IPs must never go to an exit node. */
    if(best&&best->kind==LEGACY_RP_EXIT&&is_cgnat((legacy_prefix4){ip,32}))return NULL;
    return best;
}
int legacy_routeplan_cleanup(const legacy_rp_ops *ops,legacy_rp_txn *t){
    if(!ops||!ops->remove_owned||!t||t->installed.n>LEGACY_RP_MAX)return -2;
    /* Stop at first failure; keep prerequisites (especially bypasses) intact. */
    while(t->installed.n){
        if(ops->remove_owned(ops->ctx,&t->installed.routes[t->installed.n-1]))return -2;
        t->installed.n--;
    }
    return 0;
}
int legacy_routeplan_install(const legacy_routeplan *p,const legacy_rp_ops *ops,legacy_rp_txn *t){
    if(!p||p->n>LEGACY_RP_MAX||!ops||!ops->add||!ops->remove_owned||!t||t->installed.n)return -1;
    for(size_t i=0;i<p->n;i++){
        if(ops->add(ops->ctx,&p->routes[i]))return legacy_routeplan_cleanup(ops,t)==0?-1:-2;
        t->installed.routes[t->installed.n++]=p->routes[i];
    }
    return 0;
}
