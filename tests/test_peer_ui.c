#define main direct_suite_main
#include "test_direct.c"
#undef main
static Mesh *endpoint(void){
    Mesh*m=calloc(1,sizeof(*m));m->dev=calloc(1,sizeof(*m->dev));uint8_t priv[32];
    wireguard_random_bytes(priv,32);
    assert(wireguard_device_init(m->dev,priv));legacy_disco_key_derive(priv,m->disco_private);
    m->udp=-1;m->count=1;m->home=1;m->regions=1;m->relays[0].id=1;m->relays[0].d=(LegacyDerp*)1;
    Peer*p=m->peers;p->route_added=1;p->wg=m->dev->peers;p->region=1;p->have_disco=1;return m;
}
int main(void){
    int out[2],in[2];assert(pipe(out)==0 && pipe(in)==0);
    int rd=dup(out[0]);assert(rd>3 && dup2(out[1],3)==3 && dup2(in[0],0)==0);
    assert(!fcntl(rd,F_SETFL,O_NONBLOCK));
    wireguard_init();Mesh*a=endpoint(),*b=endpoint();struct sockaddr_in ep={0};
    peer(a,b,&ep);peer(b,a,&ep);
    a->map=cJSON_Parse("{\"Peers\":[{\"Name\":\"laptop.example.\",\"User\":7,\"Online\":true,\"Addresses\":[\"100.64.0.7/32\"]},{\"Addresses\":[\"100.64.0.8/32\"]}],\"UserProfiles\":[{\"ID\":7,\"DisplayName\":\"Example\"}]}");
    assert(inet_pton(AF_INET,"100.64.0.7",a->peers->addr)==1);
    publish_map(a);LTReport report;
    assert(read(rd,&report,sizeof report)==sizeof report && report.can_ping && report.online==1);
    assert(!strcmp(report.host,"laptop")&&!strcmp(report.owner,"Example"));
    assert(read(rd,&report,sizeof report)==sizeof report && !report.can_ping && !report.online);
    LTProbe q={.token=42,.ip={100,64,0,7}};
    assert(write(in[1],&q,sizeof q)==sizeof q);ping_request(a);
    assert(captured_len==124);
    uint8_t wrong[32]={2,0},sealed[110];
    assert(legacy_disco_seal(b->disco_private,b->peers->disco,wrong,sizeof wrong,sealed,sizeof sealed)==110);
    process_disco(a,a->relays,a->peers,NULL,sealed,sizeof sealed);
    assert(read(rd,&report,sizeof report)<0);
    uint8_t request[124];memcpy(request,captured,sizeof request);
    process_disco(b,b->relays,b->peers,NULL,request,sizeof request);
    assert(captured_len==110);tick+=23;
    process_disco(a,a->relays,a->peers,NULL,captured,captured_len);
    assert(read(rd,&report,sizeof report)==sizeof report && report.token==42 && report.ms==23 && report.result==2);
    process_disco(a,a->relays,a->peers,NULL,captured,captured_len);
    assert(read(rd,&report,sizeof report)<0);
    puts("PASS map before traffic, unknown fields, two DISCO endpoints, simulated relay, wrong and duplicate replies");
}
