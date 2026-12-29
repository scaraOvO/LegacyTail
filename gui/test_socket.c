#include "lt_socket.h"
#include <stdio.h>
int main(int argc, char **argv) {
    char out[256], error[256];
    if (argc!=3) return 2;
    if (lt_request(argv[1],argv[2],out,sizeof(out),error,sizeof(error))) { fprintf(stderr,"%s\n",error); return 1; }
    puts(out); return 0;
}
