#define main supervisor_main
#define LT_TEST_BUILD 1
#include "../src/service.c"
#undef main
#include <assert.h>
static void simulate(int mode,int result){
    prompt_mode=mode;
    prompt_pid=fork();
    assert(prompt_pid>=0);
    if(!prompt_pid)_exit(result);
    for(int i=0;i<100 && prompt_pid>0;i++){usleep(10000);reap_prompt();}
    assert(prompt_pid==-1);
}
int main(void){
    char json[JSON_CAP];
    assert(!autostart);
    simulate(1,2);assert(!autostart && !marker(LT_AUTOSTART));
    simulate(1,1);assert(!autostart);
    simulate(1,0);assert(autostart && marker(LT_AUTOSTART));
    simulate(2,2);assert(autostart);
    simulate(2,0);assert(!autostart && !marker(LT_AUTOSTART));
    simulate(0,3);assert(!desired && !autostart);
    assert(json_status(json,sizeof json,1,1,NULL)>0);
    assert(strstr(json,"\"pending\":false") && !strstr(json,"https://"));
    puts("PASS cancel, failure, approval, persistence, login isolation");
}
