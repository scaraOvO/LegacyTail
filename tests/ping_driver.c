#include "legacy_ping.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
void esp_fill_random(void *p,size_t n){int fd=open("/dev/urandom",O_RDONLY);if(fd<0||read(fd,p,n)!=(ssize_t)n)exit(2);close(fd);}
static void dec(const char *s,unsigned char *p){for(int i=0;i<32;i++){char b[3]={s[i*2],s[i*2+1],0};p[i]=strtoul(b,NULL,16);}}
int main(int argc,char **argv){if(argc!=4)return 2;unsigned char priv[32],pub[32];dec(argv[1],priv);dec(argv[2],pub);return legacy_ping_direct(priv,pub,"100.64.1.2","100.64.1.3",argv[3])?1:0;}
