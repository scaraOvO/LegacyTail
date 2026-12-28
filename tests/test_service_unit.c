/* Tests core observation/state transitions without requiring sockets. */
#define main supervisor_main
#define LT_TEST_BUILD 1
#include "../src/service.c"
#undef main
#include <assert.h>
int main(void){
    char out[JSON_CAP];
    clear_observations();
    desired=1;
    observe("Assigned node address: 100.64.1.2/32");
    assert(!strcmp(address,"100.64.1.2/32"));
    observe("MESH READY: utun0, 2/2 routes");
    assert(ready && !strcmp(state,"connected"));
    observe("Peer route installed: 100.64.1.3");
    observe("DISCO ping replied: 100.64.1.3 via DERP 1.");
    observe("WireGuard session ready: 100.64.1.4");
    observe("Peer route installed: 192.168.1.1");
    assert(peer_count==2);
    assert(json_status(out,sizeof(out),1,1,NULL)>0);
    assert(strstr(out,"\"route\":\"DERP\""));
    assert(!strstr(out,"192.168.1.1"));
    observe("Mesh down: TX=1 RX=1.");
    assert(!ready && !address[0] && !peer_count);
    assert(!strcmp(state,"retrying"));
    stop_child();
    assert(!desired && !ready && !strcmp(state,"stopped"));
    observe("MESH READY: forged stale message");
    assert(!ready&&!strcmp(state,"stopped"));
    observe("Login URL (open on a modern browser)");
    assert(auth_required);
    assert(json_status(out,sizeof(out),0,0,"Invalid command")>0);
    assert(strstr(out,"\"ok\":false"));
    puts("service unit: readiness, peer observations, reconnect clearing, stop state, authorization status passed");
    return 0;
}
