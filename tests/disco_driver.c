#include "legacy_disco.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
void esp_fill_random(void*p,size_t n){int f=open("/dev/urandom",O_RDONLY);if(f<0||read(f,p,n)!=(ssize_t)n)exit(2);close(f);}
static void dec(const char*s,uint8_t*b,size_t n){for(size_t i=0;i<n;i++){char t[]={s[2*i],s[2*i+1],0};b[i]=(uint8_t)strtoul(t,NULL,16);}}
int main(int argc,char**argv){
    if(argc!=5||strlen(argv[4])>4096||strlen(argv[4])%2)return 2;
    uint8_t a[32],b[32],c[32],p[2048],r[110];dec(argv[1],a,32);dec(argv[2],b,32);dec(argv[3],c,32);dec(argv[4],p,strlen(argv[4])/2);
    int n=legacy_disco_pong(a,b,c,901,p,strlen(argv[4])/2,r,sizeof(r));if(n<0)return 1;
    for(int i=0;i<n;i++)printf("%02x",r[i]);puts("");return 0;
}
