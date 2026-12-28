#include "legacy_disco.h"
#include "nacl_box.h"
#include "x25519.h"
#include "crypto.h"
#include "blake2s.h"
#include "esp_random.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
static const uint8_t magic[6]={0x54,0x53,0xf0,0x9f,0x92,0xac};
int legacy_disco_key_decode(const char*s,uint8_t out[32]){
    if(!s||strncmp(s,"discokey:",9)||strlen(s+9)!=64)return -1;
    for(unsigned i=0;i<32;i++){char t[]={s[9+2*i],s[10+2*i],0};if(!isxdigit((unsigned char)t[0])||!isxdigit((unsigned char)t[1]))return -1;out[i]=(uint8_t)strtoul(t,NULL,16);}
    uint8_t zero[32]={0};return crypto_equal(out,zero,32)?-1:0;
}
void legacy_disco_key_derive(const uint8_t node_private[32],uint8_t disco_private[32]){
    static const char label[]="LegacyTail disco private key v1";
    blake2s(disco_private,32,node_private,32,(const uint8_t*)label,sizeof(label)-1);
}
int legacy_disco_pong(const uint8_t priv[32],const uint8_t peer_disco[32],const uint8_t peer_node[32],uint16_t region,const uint8_t *packet,size_t n,uint8_t *reply,size_t cap){
    // 6 magic + 32 public key + 24 nonce + 16 tag + 2 type/version + 12 txid
    if(n<92||n>2048||cap<110||!region||memcmp(packet,magic,6)||!crypto_equal(packet+6,peer_disco,32))return -1;
    uint8_t p[2048];if(nacl_box_open(p,packet+62,n-62,packet+38,peer_disco,priv))return -1;
    size_t len=n-78;
    if(len<14||p[0]!=1||p[1]!=0){crypto_zero(p,sizeof(p));return -1;}
    // NodeKey is optional for older clients, but if present it must agree with
    // the authenticated map and DERP packet sender. All-zero means padding.
    if(len>=46){uint8_t zero[32]={0};if(!crypto_equal(p+14,zero,32)&&!crypto_equal(p+14,peer_node,32)){crypto_zero(p,sizeof(p));return -1;}}
    uint8_t pong[32]={2,0};memcpy(pong+2,p+2,12);crypto_zero(p,sizeof(p));
    // Source of a relayed ping: IPv4-mapped 127.3.3.40:DERPRegion
    pong[24]=0xff;pong[25]=0xff;pong[26]=127;pong[27]=3;pong[28]=3;pong[29]=40;
    pong[30]=(uint8_t)(region>>8);pong[31]=(uint8_t)region;
    memcpy(reply,magic,6);x25519_base(reply+6,priv,1);esp_fill_random(reply+38,24);
    if(nacl_box(reply+62,pong,sizeof(pong),reply+38,peer_disco,priv))return -1;
    return 110;
}
int legacy_disco_open(const uint8_t priv[32],const uint8_t peer[32],const uint8_t *packet,size_t n,uint8_t *plain,size_t cap){
    if(n<80||n>2048||cap<n-78||memcmp(packet,magic,6)||!crypto_equal(packet+6,peer,32))return -1;
    if(nacl_box_open(plain,packet+62,n-62,packet+38,peer,priv))return -1;
    return (int)n-78;
}
int legacy_disco_seal(const uint8_t priv[32],const uint8_t peer[32],const uint8_t *plain,size_t n,uint8_t *packet,size_t cap){
    if(n<2||n>1970||cap<n+78)return -1;
    memcpy(packet,magic,6);x25519_base(packet+6,priv,1);esp_fill_random(packet+38,24);
    return nacl_box(packet+62,plain,n,packet+38,peer,priv)?-1:(int)(n+78);
}
int legacy_disco_valid_ping(const uint8_t *plain,size_t n,const uint8_t peer_node[32]){
    uint8_t zero[32]={0};
    return n>=14&&plain[0]==1&&plain[1]==0&&(n<46||crypto_equal(plain+14,zero,32)||crypto_equal(plain+14,peer_node,32));
}
