/* Host integration test exercises the real mesh UDP DISCO/WireGuard path.
   DERP is replaced with a capture stub, and no system routes are installed. */
#include "legacy_direct.h"
/* The sandbox exposes only loopback. Permit it solely in our test's mesh
   translation unit; the production endpoint parser still rejects it. */
static int test_endpoint_valid(const struct sockaddr_in *a){
    return legacy_endpoint_valid(a)||(a->sin_family==AF_INET&&a->sin_port&&ntohl(a->sin_addr.s_addr)==0x7f000001);
}
#define legacy_endpoint_valid test_endpoint_valid
#include "../src/mesh.c"
#undef legacy_endpoint_valid
#include <assert.h>
#include "x25519.h"
#include <fcntl.h>
#include <ifaddrs.h>
static uint32_t tick=1000;
static unsigned relayed,delivered;
uint32_t wireguard_sys_now(void){return tick;}
void wireguard_random_bytes(void*p,size_t n){int fd=open("/dev/urandom",O_RDONLY);assert(fd>=0);assert(read(fd,p,n)==(ssize_t)n);close(fd);}
void esp_fill_random(void*p,size_t n){wireguard_random_bytes(p,n);}
void wireguard_tai64n_now(uint8_t *out){memset(out,0,12);out[0]=0x40;U32TO8_BIG(out+8,tick);}
bool wireguard_is_under_load(void){return false;}
LegacyDerp *legacy_derp_open(const char*h,const char*d,const char*c,const char*p,int i,int r,int port,const uint8_t*pk,const uint8_t*rk,const unsigned char*ca,size_t n){return NULL;}
void legacy_derp_close(LegacyDerp*d){}
int legacy_derp_failed(LegacyDerp*d){return 0;}
static uint8_t captured[256];static size_t captured_len;
int legacy_derp_send_to(LegacyDerp*d,const uint8_t*peer,const void*packet,size_t n){if(n<=sizeof captured){memcpy(captured,packet,n);captured_len=n;}relayed++;return 0;}
int legacy_tun_send_any(int fd,const uint8_t *p,size_t n){delivered++;return 0;}
static struct sockaddr_in socket_address(int fd){
    struct sockaddr_in a;socklen_t sz=sizeof(a);assert(getsockname(fd,(struct sockaddr*)&a,&sz)==0);
    a.sin_addr.s_addr=htonl(0x7f000001);assert(test_endpoint_valid(&a));return a;
}
static Mesh *make(void){
    Mesh*m=calloc(1,sizeof(*m));m->dev=calloc(1,sizeof(*m->dev));uint8_t priv[32];wireguard_random_bytes(priv,32);
    assert(wireguard_device_init(m->dev,priv));legacy_disco_key_derive(priv,m->disco_private);
    m->udp=legacy_direct_open();assert(m->udp>=0);m->count=1;m->home=1;m->regions=1;m->relays[0].id=1;m->relays[0].d=(LegacyDerp*)1;
    Peer*p=&m->peers[0];p->route_added=1;p->wg=&m->dev->peers[0];p->region=1;p->have_disco=1;return m;
}
static void peer(Mesh*m,Mesh*other,const struct sockaddr_in *ep){
    Peer*p=&m->peers[0];assert(wireguard_peer_init(m->dev,p->wg,other->dev->public_key,NULL));x25519_base(p->disco,other->disco_private,1);
    p->candidates.addr[0]=*ep;p->candidates.count=1;strcpy(p->ip,"test-peer");
}
static void rx(Mesh*m){fd_set r;FD_ZERO(&r);FD_SET(m->udp,&r);struct timeval tv={1,0};assert(select(m->udp+1,&r,NULL,NULL,&tv)==1);receive_udp(m);}
static void stun(void){
    uint8_t tx[12]={1,2,3};uint8_t b[32]={1,1,0,12,0x21,0x12,0xa4,0x42};
    memcpy(b+8,tx,12);b[21]=0x20;b[23]=8;b[25]=1;
    b[26]=0xc3^0x21;b[27]=0x50^0x12;b[28]=192^0x21;b[29]=0^0x12;b[30]=2^0xa4;b[31]=9^0x42;
    struct sockaddr_in a;assert(!legacy_stun_response(b,sizeof(b),tx,&a));assert(ntohs(a.sin_port)==50000);assert(ntohl(a.sin_addr.s_addr)==0xc0000209);
    b[8]^=1;assert(legacy_stun_response(b,sizeof(b),tx,&a));b[8]^=1;assert(legacy_stun_response(b,sizeof(b)-1,tx,&a));b[23]=9;assert(legacy_stun_response(b,sizeof(b),tx,&a));
    assert(legacy_endpoint_parse("100.64.1.1:3000",&a));assert(legacy_endpoint_parse("127.0.0.1:3000",&a));assert(legacy_endpoint_parse("224.1.1.1:3000",&a));assert(!legacy_endpoint_parse("192.168.1.2:3000",&a));
}
int main(void){
    stun();wireguard_init();Mesh*a=make(),*b=make();struct sockaddr_in aa=socket_address(a->udp),ba=socket_address(b->udp);
    peer(a,b,&ba);peer(b,a,&aa);Peer*ap=a->peers,*bp=b->peers;
    /* Authenticated pong with no outstanding probe cannot select a path. */
    uint8_t fake[32]={2,0},sealed[110];int n=legacy_disco_seal(b->disco_private,bp->disco,fake,sizeof(fake),sealed,sizeof(sealed));
    assert(n==110);assert(!udp_send(b,&aa,sealed,n));rx(a);assert(!direct_ready(ap,tick));
    probe(a,ap,0,tick);rx(b);rx(a);rx(a);rx(b);
    assert(direct_ready(ap,tick)&&direct_ready(bp,tick));assert(legacy_endpoint_equal(&ap->direct,&ba));
    assert(!relayed);initiate(a,ap,tick);rx(b);rx(a);assert(wg_peer_can_send(ap->wg));
    assert(!tx_data(a,ap,NULL,0));rx(b);assert(wg_peer_can_send(bp->wg));
    assert(!tx_data(b,bp,NULL,0));rx(a);assert(!relayed);
    uint8_t ip1[4]={100,64,1,2},ip2[4]={100,64,1,3};
    memcpy(ap->flows.local,ip1,4);memcpy(ap->flows.remote,ip2,4);
    memcpy(ap->addr,ip2,4);memcpy(bp->addr,ip1,4);
    memcpy(bp->flows.local,ip2,4);memcpy(bp->flows.remote,ip1,4);
    b->map=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.1.2/32\"],\"DstPorts\":[{\"IP\":\"100.64.1.3/32\",\"Ports\":{\"First\":53,\"Last\":53}}],\"IPProto\":[17]}]}");assert(b->map);
    uint8_t pkt[28]={0x45,0,0,28,0,0,0,0,64,17,0,0};memcpy(pkt+12,ip1,4);memcpy(pkt+16,ip2,4);
    uint16_t check=checksum(pkt,20);pkt[10]=check>>8;pkt[11]=check;pkt[20]=0xc0;pkt[21]=1;pkt[23]=53;pkt[25]=8;
    assert(legacy_flow_allow_acl(&ap->flows,pkt,sizeof(pkt),1,tick,a->map));
    assert(!tx_data(a,ap,pkt,sizeof(pkt)));rx(b);assert(delivered==1&&b->rx==1);
    pkt[23]=54;assert(!tx_data(a,ap,pkt,sizeof(pkt)));rx(b);assert(delivered==1&&b->drop==1);
    uint8_t v6[48]={0x60,0,0,0,0,8,58,64};
    assert(legacy_ipv6_node_addr("fd7a:115c:a1e0::1",ap->flows6.local));
    assert(legacy_ipv6_node_addr("fd7a:115c:a1e0::2",ap->flows6.remote));
    memcpy(bp->flows6.local,ap->flows6.remote,16);memcpy(bp->flows6.remote,ap->flows6.local,16);
    ap->route6=bp->route6=1;
    memcpy(v6+8,ap->flows6.local,16);memcpy(v6+24,ap->flows6.remote,16);v6[40]=128;v6[44]=1;
    cJSON_Delete((cJSON*)b->map);
    b->map=cJSON_Parse("{\"PacketFilter\":[{\"SrcIPs\":[\"fd7a:115c:a1e0::/48\"],\"DstPorts\":[{\"IP\":\"fd7a:115c:a1e0::2\",\"Ports\":{\"First\":0,\"Last\":65535}}],\"IPProto\":[58]}]}");
    assert(b->map);assert(!tx_data(a,ap,v6,sizeof(v6)));rx(b);assert(delivered==2);
    v6[23]^=3;assert(!tx_data(a,ap,v6,sizeof(v6)));rx(b);assert(delivered==2&&b->drop==2);
    cJSON_Delete((cJSON*)b->map);b->map=NULL;
    tick+=16000;assert(!direct_ready(ap,tick));assert(!tx_data(a,ap,NULL,0));assert(relayed==1);
    close(a->udp);close(b->udp);free(a->dev);free(b->dev);free(a);free(b);
    puts("STUN XOR address and hostile response rejection, endpoint validation, disco pong nonce challenge, bidirectional direct WireGuard over actual UDP sockets, ACL allow/deny, DERP fallback PASS");
    return 0;
}
