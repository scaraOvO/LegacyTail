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
    int rp[2],qp[2];assert(!pipe(rp)&&!pipe(qp));
    report_fd=rp[0];query_fd=qp[1];assert(!nonblock(report_fd));
    LTReport row={.ip={100,64,0,7},.online=1,.can_ping=1,.host="laptop",.owner="Example"};
    assert(write(rp[1],&row,sizeof row)==sizeof row);read_reports();
    assert(json_status(out,sizeof out,1,1,NULL)>0 && strstr(out,"\"owner\":\"Example\"") && strstr(out,"\"online\":true"));
    ready=1;assert(queue_ping("100.64.0.8"));assert(!queue_ping("100.64.0.7"));
    LTProbe q;assert(read(qp[0],&q,sizeof q)==sizeof q && !memcmp(q.ip,row.ip,4));
    row.token=q.token;row.result=1;row.ms=18;
    assert(write(rp[1],&row,sizeof row)==sizeof row);read_reports();
    assert(strstr(ping_result,"18 ms") && !probe_deadline);
    next_probe=0;assert(!queue_ping("100.64.0.7"));probe_deadline=1;read_reports();
    assert(!strcmp(ping_result,"请求超时"));close_reports();close(rp[1]);close(qp[0]);
    puts("PASS metadata pipe, node selection, response, timeout");
    puts("service unit: readiness, peer observations, reconnect clearing, stop state, authorization status passed");
    return 0;
}
