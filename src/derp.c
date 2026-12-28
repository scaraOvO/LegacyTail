/* DERP transport. TLS server authentication mandatory. */
#include "legacy_derp.h"
#include "wireguard.h"
#include "esp_random.h"
#include "nacl_box.h"
#include "x25519.h"
#include "crypto.h"
#include <mbedtls/ssl.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/error.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

struct LegacyDerp {
    mbedtls_ssl_context ssl;mbedtls_ssl_config conf;mbedtls_net_context net;
    mbedtls_x509_crt roots;mbedtls_ctr_drbg_context rng;
    uint8_t remote[32];
    int failed;
    uint8_t pin[32];int pin_set,pin_match;
};
static int entropy(void *ctx,unsigned char *out,size_t n){(void)ctx;esp_fill_random(out,n);return 0;}
static int tls_write(LegacyDerp *d,const void *buf,size_t n){
    const unsigned char *p=buf;
    while(n){int k=mbedtls_ssl_write(&d->ssl,p,n);if(k==MBEDTLS_ERR_SSL_WANT_READ||k==MBEDTLS_ERR_SSL_WANT_WRITE)continue;
        if(k<=0){d->failed=1;return -1;}p+=k;n-=k;}return 0;
}
static int tls_read(LegacyDerp *d,void *buf,size_t n){
    unsigned char *p=buf;size_t total=n;
    while(n){int k=mbedtls_ssl_read(&d->ssl,p,n);if(k==MBEDTLS_ERR_SSL_WANT_READ||k==MBEDTLS_ERR_SSL_WANT_WRITE)continue;
        if(k<=0){if(k==MBEDTLS_ERR_SSL_TIMEOUT&&n==total)return 1;d->failed=1;return -1;}
        p+=k;n-=k;}return 0;
}
static int send_frame(LegacyDerp *d,uint8_t type,const void *p,uint32_t n){
    uint8_t hdr[5]={type,(uint8_t)(n>>24),(uint8_t)(n>>16),(uint8_t)(n>>8),(uint8_t)n};
    return tls_write(d,hdr,sizeof(hdr))||tls_write(d,p,n)?-1:0;
}
static int read_frame(LegacyDerp *d,uint8_t *type,uint8_t *buf,size_t cap,size_t *len){
    uint8_t hdr[5];int r=tls_read(d,hdr,5);if(r)return r;
    uint32_t n=((uint32_t)hdr[1]<<24)|((uint32_t)hdr[2]<<16)|((uint32_t)hdr[3]<<8)|hdr[4];
    if(n>cap){fprintf(stderr,"DERP frame too large.\n");d->failed=1;return -1;}
    if(n&&tls_read(d,buf,n)){d->failed=1;return -1;}*type=hdr[0];*len=n;return 0;
}
static void logerr(const char *stage,int err){
    char b[256];mbedtls_strerror(err,b,sizeof(b));fprintf(stderr,"DERP %s: %s (%d)\n",stage,b,err);
}
static int parse_pin(const char *s,uint8_t out[32]){
    if(!s||!*s)return -1;if(!strncmp(s,"sha256-raw:",11))s+=11;
    unsigned i=0;int high=-1;
    for(;*s;s++){if(*s==':')continue;unsigned char c=(unsigned char)*s;int v;
        if(c>='0'&&c<='9')v=c-'0';else if(c>='a'&&c<='f')v=c-'a'+10;else if(c>='A'&&c<='F')v=c-'A'+10;else return -1;
        if(high<0)high=v;else{if(i>=32)return -1;out[i++]=(uint8_t)(high*16+v);high=-1;}}
    return i==32&&high<0?0:-1;
}
/* A SHA-256 fingerprint of the entire leaf certificate is an explicit trust
   anchor. Match exact certificate, preserve all other failures incl. expiry. */
static int verify_pin(void *ctx,mbedtls_x509_crt *crt,int depth,uint32_t *flags){
    LegacyDerp *d=ctx;
    if(depth==0){uint8_t h[32];if(mbedtls_sha256(crt->raw.p,crt->raw.len,h,0)||!crypto_equal(h,d->pin,32)){
            *flags|=MBEDTLS_X509_BADCERT_OTHER;return 0;}
        d->pin_match=1;
    }
    *flags&=~(MBEDTLS_X509_BADCERT_NOT_TRUSTED|MBEDTLS_X509_BADCERT_CN_MISMATCH);
    return 0;
}
LegacyDerp *legacy_derp_open(const char *host,const char *dial_host,const char *cert_name,const char *pin,int allow_insecure,int preferred_relay,int port,const uint8_t priv[32],const uint8_t peer[32],const unsigned char *ca,size_t ca_len){
    if(!host||!host[0]||strlen(host)>200||strspn(host,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")!=strlen(host)||port<1||port>65535)return NULL;
    if(!dial_host||!dial_host[0])dial_host=host;
    if(!cert_name||!cert_name[0])cert_name=host;
    if(strlen(dial_host)>200||strspn(dial_host,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-")!=strlen(dial_host)
        ||strlen(cert_name)>200||strspn(cert_name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-")!=strlen(cert_name))return NULL;
    LegacyDerp *d=calloc(1,sizeof(*d));if(!d)return NULL;
    mbedtls_ssl_init(&d->ssl);mbedtls_ssl_config_init(&d->conf);mbedtls_net_init(&d->net);
    mbedtls_x509_crt_init(&d->roots);mbedtls_ctr_drbg_init(&d->rng);memcpy(d->remote,peer,32);
    if(pin&&*pin){if(parse_pin(pin,d->pin)){fprintf(stderr,"DERP expected SHA256 fingerprint malformed.\n");goto fail;}d->pin_set=1;}
    int r=mbedtls_x509_crt_parse(&d->roots,ca,ca_len);
    if(r<0){logerr("CA roots",r);goto fail;}
    r=mbedtls_ctr_drbg_seed(&d->rng,entropy,NULL,(const unsigned char*)"LegacyTail DERP",15);
    if(r){logerr("entropy",r);goto fail;}
    r=mbedtls_ssl_config_defaults(&d->conf,MBEDTLS_SSL_IS_CLIENT,MBEDTLS_SSL_TRANSPORT_STREAM,MBEDTLS_SSL_PRESET_DEFAULT);
    if(r){logerr("TLS config",r);goto fail;}
    /* Only a deliberately opted-in and map-authorized test relay may use
       unauthenticated TLS; an explicit certificate pin always wins. */
    int insecure=allow_insecure&&!d->pin_set;
    mbedtls_ssl_conf_authmode(&d->conf,insecure?MBEDTLS_SSL_VERIFY_NONE:MBEDTLS_SSL_VERIFY_REQUIRED);
    if(insecure)puts("WARNING: certificate verification disabled for this explicitly opted-in test DERP only.");
    mbedtls_ssl_conf_ca_chain(&d->conf,&d->roots,NULL);
    if(d->pin_set)mbedtls_ssl_conf_verify(&d->conf,verify_pin,d);
    mbedtls_ssl_conf_rng(&d->conf,mbedtls_ctr_drbg_random,&d->rng);
    mbedtls_ssl_conf_read_timeout(&d->conf,15000);
    r=mbedtls_ssl_setup(&d->ssl,&d->conf);if(r){logerr("TLS setup",r);goto fail;}
    r=mbedtls_ssl_set_hostname(&d->ssl,cert_name);if(r){logerr("hostname",r);goto fail;}
    char p[8];snprintf(p,sizeof(p),"%d",port);
    printf("Connecting to DERP %s:%d (TLS %s).\n",dial_host,port,insecure?"test-only unverified":d->pin_set?"certificate fingerprint":"certificate chain and hostname");fflush(stdout);
    r=mbedtls_net_connect(&d->net,dial_host,p,MBEDTLS_NET_PROTO_TCP);if(r){logerr("TCP connect",r);goto fail;}
    mbedtls_ssl_set_bio(&d->ssl,&d->net,mbedtls_net_send,mbedtls_net_recv,mbedtls_net_recv_timeout);
    do{r=mbedtls_ssl_handshake(&d->ssl);}while(r==MBEDTLS_ERR_SSL_WANT_READ||r==MBEDTLS_ERR_SSL_WANT_WRITE);
    if(r){logerr("TLS handshake",r);uint32_t flags=mbedtls_ssl_get_verify_result(&d->ssl);
        if(flags){char b[512];mbedtls_x509_crt_verify_info(b,sizeof(b),"  ",flags);fprintf(stderr,"%s",b);}
        goto fail;}
    if(!insecure&&(mbedtls_ssl_get_verify_result(&d->ssl)||(d->pin_set&&!d->pin_match))){fprintf(stderr,"DERP TLS certificate verification failed.\n");goto fail;}
    printf("DERP %s TLS: %s\n",insecure?"UNVERIFIED test":"verified",mbedtls_ssl_get_version(&d->ssl));
    char req[512];int k=snprintf(req,sizeof(req),"GET /derp HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n",host);
    if(k<0||(size_t)k>=sizeof(req)||tls_write(d,req,k))goto fail;
    char h[8192];size_t i;
    for(i=0;i<sizeof(h)-1;i++){if(tls_read(d,h+i,1))goto fail;if(i>=3&&!memcmp(h+i-3,"\r\n\r\n",4))break;}
    if(i==sizeof(h)-1||strncmp(h,"HTTP/1.1 101 ",13)){fprintf(stderr,"DERP HTTP Upgrade not accepted.\n");goto fail;}
    uint8_t buf[8192],type;size_t n;
    if(read_frame(d,&type,buf,sizeof(buf),&n)||type!=1||n<40||memcmp(buf,"DERP\xf0\x9f\x94\x91",8)){fprintf(stderr,"DERP ServerKey missing or malformed.\n");goto fail;}
    uint8_t server[32];memcpy(server,buf+8,32);
    static const char ci[]="{\"Version\":2,\"CanAckPings\":true,\"IsProber\":false}";
    x25519_base(buf,priv,1);esp_fill_random(buf+32,24);
    if(nacl_box(buf+56,(const uint8_t*)ci,sizeof(ci)-1,buf+32,server,priv)||send_frame(d,2,buf,56+sizeof(ci)-1+16))goto fail;
    if(read_frame(d,&type,buf,sizeof(buf),&n)||type!=3||n<40){fprintf(stderr,"DERP ServerInfo missing.\n");goto fail;}
    uint8_t *plain=malloc(n-24-16+1);if(!plain)goto fail;
    r=nacl_box_open(plain,buf+24,n-24,buf,server,priv);
    crypto_zero(plain,n-40+1);free(plain);if(r){fprintf(stderr,"DERP ServerInfo authentication failed.\n");goto fail;}
    uint8_t preferred=preferred_relay?1:0;if(send_frame(d,7,&preferred,1))goto fail;
    puts(insecure?"DERP session ready (TLS peer identity not verified).":"Authenticated DERP session ready.");fflush(stdout);return d;
fail:legacy_derp_close(d);return NULL;
}
int legacy_derp_send_to(LegacyDerp *d,const uint8_t peer[32],const void *packet,size_t n){
    if(!d||d->failed||n>2048)return -1;uint8_t b[32+2048];memcpy(b,peer,32);memcpy(b+32,packet,n);
    return send_frame(d,4,b,n+32);
}
int legacy_derp_send(LegacyDerp *d,const void *packet,size_t n){return d?legacy_derp_send_to(d,d->remote,packet,n):-1;}
int legacy_derp_recv_from(LegacyDerp *d,uint8_t peer[32],void *packet,size_t cap,unsigned wait_ms){
    if(!d||d->failed)return -1;
    uint32_t start=wireguard_sys_now();
    while((uint32_t)(wireguard_sys_now()-start)<wait_ms){
        uint32_t elapsed=wireguard_sys_now()-start;if(elapsed>=wait_ms)break;
        mbedtls_ssl_conf_read_timeout(&d->conf,wait_ms-elapsed);
        uint8_t type;uint8_t *b=malloc(65568);if(!b)return -1;size_t n=0;int r=read_frame(d,&type,b,65568,&n);
        if(r){free(b);return -1;}
        if(type==5&&n>=32&&n-32<=cap){
            memcpy(peer,b,32);memcpy(packet,b+32,n-32);free(b);return (int)(n-32);}
        if(type==0x12&&n==8)send_frame(d,0x13,b,8);
        if(type==8&&n>=32){puts("DERP reports peer unavailable in region.");free(b);return -1;}
        if(type==0x15){puts("DERP server restarting.");d->failed=1;free(b);return -1;}
        free(b);
    }return -1;
}
int legacy_derp_recv(LegacyDerp *d,void *packet,size_t cap,unsigned wait_ms){
    unsigned start=wireguard_sys_now();uint8_t peer[32];
    while((uint32_t)(wireguard_sys_now()-start)<wait_ms){
        unsigned elapsed=wireguard_sys_now()-start;if(elapsed>=wait_ms)return -1;
        int n=legacy_derp_recv_from(d,peer,packet,cap,wait_ms-elapsed);
        if(n<0||crypto_equal(peer,d->remote,32))return n;
    }return -1;
}
void legacy_derp_close(LegacyDerp *d){
    if(!d)return;mbedtls_net_free(&d->net);mbedtls_ssl_free(&d->ssl);mbedtls_ssl_config_free(&d->conf);
    mbedtls_ctr_drbg_free(&d->rng);mbedtls_x509_crt_free(&d->roots);crypto_zero(d,sizeof(*d));free(d);
}

int legacy_derp_fd(LegacyDerp *d){return d?d->net.fd:-1;}
int legacy_derp_pending(LegacyDerp *d){return d&&mbedtls_ssl_check_pending(&d->ssl);}
int legacy_derp_failed(LegacyDerp *d){return !d||d->failed;}
