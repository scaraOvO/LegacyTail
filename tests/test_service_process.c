/* Exercise the real foreground child supervision code independently of a
 * privileged local IPC socket. Paths and ownership are isolated by test. */
#define main supervisor_main
#define LT_TEST_BUILD 1
#include "../src/service.c"
#undef main
#include <assert.h>
static void until_ready(void){
    for(int i=0;i<100&&!ready;i++){tick();usleep(20000);}
    assert(ready && child>0 && !strcmp(state,"connected"));
}
int main(void){
    int fd=open(LT_IDENTITY,O_WRONLY|O_CREAT|O_EXCL,0600);assert(fd>=0);
    char keys[64]={0};assert(write(fd,keys,sizeof(keys))==sizeof(keys));close(fd);
    desired=1;assert(start_child()==0);until_ready();
    assert(!strcmp(address,"100.64.1.2/32"));
    pid_t old=child;assert(!kill(child,SIGKILL));
    for(int i=0;i<200&&(child==old||!ready);i++){tick();usleep(20000);}
    assert(child>0&&child!=old&&ready);
    stop_child();for(int i=0;i<100&&child>0;i++){tick();usleep(20000);}
    assert(child<0&&!ready&&!desired&&!strcmp(state,"stopped"));
    puts("service process: real fork/exec, readiness, unexpected exit/reconnect and stop passed");
    return 0;
}
