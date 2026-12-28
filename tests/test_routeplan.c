#include "legacy_routeplan.h"
#include "legacy_route_darwin.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define K1 "nodekey:1111111111111111111111111111111111111111111111111111111111111111"
#define K2 "nodekey:2222222222222222222222222222222222222222222222222222222222222222"
#define K3 "nodekey:3333333333333333333333333333333333333333333333333333333333333333"
static const char mapjson[]="{\"Node\":{\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":["
"{\"Key\":\"" K1 "\",\"Addresses\":[\"100.64.0.2/32\"],\"AllowedIPs\":[\"100.64.0.2/32\",\"10.2.0.0/16\",\"0.0.0.0/0\"],\"PrimaryRoutes\":[\"10.2.0.0/16\"]},"
"{\"Key\":\"" K2 "\",\"Addresses\":[\"100.64.0.3/32\"],\"AllowedIPs\":[\"100.64.0.3/32\",\"10.2.3.0/24\",\"10.2.0.0/16\"],\"PrimaryRoutes\":[\"10.2.3.0/24\"]},"
"{\"Key\":\"" K3 "\",\"Addresses\":[\"100.64.0.4/32\",\"fd7a:115c:a1e0::1/128\"]}]}";
static uint32_t ip(const char *s){legacy_prefix4 p;assert(!legacy_prefix4_parse(s,&p));return p.ip;}
struct fake { int adds,removed,fail,remove_fail; int kinds[256]; };
static int add(void *ctx,const legacy_rp_route *r){struct fake*f=ctx;int i=f->adds++;if(i==f->fail)return -1;f->kinds[i]=r->kind;return 0;}
static int del(void *ctx,const legacy_rp_route *r){struct fake*f=ctx;if(f->remove_fail)return -1;assert(f->kinds[f->adds-2-f->removed]==(int)r->kind);f->removed++;return 0;}
int main(void){
    legacy_routeplan p;legacy_rp_options o={0};o.tunnel_ifindex=42;
    cJSON *map=cJSON_Parse(mapjson);assert(map);
    assert(!legacy_routeplan_build(map,&o,&p));assert(p.n==3);
    assert(!legacy_routeplan_lookup(&p,ip("8.8.8.8/32")));
    o.accept_routes=1;assert(!legacy_routeplan_build(map,&o,&p));assert(p.n==5);
    const legacy_rp_route *r=legacy_routeplan_lookup(&p,ip("10.2.3.8/32"));
    assert(r&&r->kind==LEGACY_RP_SUBNET&&!strcmp(r->peer_key,K2));
    assert(!legacy_prefix4_parse("10.2.0.0/16",&(legacy_prefix4){0}));
    assert(legacy_prefix4_parse("10.2.0.1/16",&(legacy_prefix4){0}));
    assert(legacy_prefix4_parse("0.0.0.0/256",&(legacy_prefix4){0}));
    legacy_prefix4 local={0xc0a80100,24};o.local=&local;o.nlocal=1;
    o.exit_node="100.64.0.2";assert(legacy_routeplan_build(map,&o,&p));
    legacy_rp_route bypass={.prefix={0xcb007101,32},.kind=LEGACY_RP_BYPASS,.ifindex=4,.gateway=0xc0a80101};
    o.bypass=&bypass;o.nbypass=1;o.underlay_complete=1;
    assert(!legacy_routeplan_build(map,&o,&p));assert(p.n==8);
    assert(p.routes[0].kind==LEGACY_RP_BYPASS&&p.routes[6].kind==LEGACY_RP_EXIT&&p.routes[7].kind==LEGACY_RP_EXIT);
    assert(legacy_routeplan_lookup(&p,0xcb007101)->kind==LEGACY_RP_BYPASS);
    assert(legacy_routeplan_lookup(&p,ip("8.8.8.8/32"))->kind==LEGACY_RP_EXIT);
    struct fake f={.fail=5};legacy_rp_ops ops={.add=add,.remove_owned=del,.ctx=&f};legacy_rp_txn t={0};
    assert(legacy_routeplan_install(&p,&ops,&t)==-1);assert(f.removed==5&&!t.installed.n);
    f=(struct fake){.fail=5,.remove_fail=1};assert(legacy_routeplan_install(&p,&ops,&t)==-2);assert(t.installed.n==5);
    f.remove_fail=0;assert(!legacy_routeplan_cleanup(&ops,&t));assert(!t.installed.n);
    uint8_t b[160];size_t n=legacy_darwin_route_encode(b,sizeof(b),1,&p.routes[0],123,7);
    assert(n==124&&b[0]==124&&b[2]==5&&b[3]==1&&b[4]==4&&b[8]==7&&b[9]==8&&b[12]==3);
    assert(b[92]==16&&b[93]==2&&b[96]==203&&b[99]==1&&b[112]==192&&b[115]==1);
    n=legacy_darwin_route_encode(b,sizeof(b),2,&p.routes[7],123,8);
    assert(n==144&&b[3]==2&&b[4]==42&&b[8]==1&&b[12]==7&&b[96]==128);
    assert(b[108]==20&&b[109]==18&&b[110]==42&&b[128]==16&&b[132]==128);
    assert(!legacy_darwin_route_encode(b,8,1,&p.routes[7],123,8));
    local=(legacy_prefix4){0x0a020000,16};assert(legacy_routeplan_build(map,&o,&p)&&!p.n);
    local=(legacy_prefix4){0xc0a80100,24};o.exit_node="100.64.0.3";assert(legacy_routeplan_build(map,&o,&p));
    cJSON_Delete(map);puts("route plan tests passed");return 0;
}
