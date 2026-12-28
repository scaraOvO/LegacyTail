#include "wireguard.h"
#include "wireguard-filter.h"
#include "crypto.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
static uint32_t tick=1000;
uint32_t wireguard_sys_now(void){return tick;}
void wireguard_random_bytes(void*p,size_t n){int fd=open("/dev/urandom",O_RDONLY);assert(fd>=0);assert(read(fd,p,n)==(ssize_t)n);close(fd);}
void wireguard_tai64n_now(uint8_t *out){memset(out,0,12);out[0]=0x40;U32TO8_BIG(out+8,tick);}
bool wireguard_is_under_load(void){return false;}
static void session(struct wireguard_device*a,struct wireguard_peer*ap,struct wireguard_device*b,struct wireguard_peer*bp){
    struct message_handshake_initiation i;struct message_handshake_response r;
    assert(wireguard_create_handshake_initiation(a,ap,&i));assert(wireguard_check_mac1(b,(uint8_t*)&i,sizeof(i)-32,i.mac1));
    assert(wireguard_process_initiation_message(b,&i)==bp);assert(wireguard_create_handshake_response(b,bp,&r));
    wireguard_start_session(bp,0);assert(wireguard_check_mac1(a,(uint8_t*)&r,sizeof(r)-32,r.mac1));
    assert(wireguard_process_handshake_response(a,ap,&r));wireguard_start_session(ap,1);
}
static uint32_t transfer(struct wireguard_peer*a,struct wireguard_peer*b){
    uint8_t msg[32]={1,2,3},enc[48],out[32];struct wireguard_keypair *tx=wg_peer_tx_keypair(a);assert(tx);
    struct wireguard_keypair*rx=get_peer_keypair_for_idx(b,tx->remote_index);assert(rx);
    uint64_t ctr=tx->sending_counter++;
    wireguard_aead_encrypt(enc,msg,32,NULL,0,ctr,tx->sending_key);
    assert(wireguard_decrypt_packet(out,enc,48,ctr,rx));assert(!memcmp(msg,out,32));
    assert(wireguard_check_replay(rx,ctr));assert(!wireguard_check_replay(rx,ctr));rx->last_rx=tick;keypair_update(b,rx);
    return tx->local_index;
}
int main(){
    struct wireguard_device a={0},b={0},c={0};uint8_t av[32],bv[32],cv[32];wireguard_random_bytes(av,32);wireguard_random_bytes(bv,32);wireguard_random_bytes(cv,32);
    wireguard_init();assert(wireguard_device_init(&a,av));assert(wireguard_device_init(&b,bv));assert(wireguard_device_init(&c,cv));
    assert(wireguard_peer_init(&a,&a.peers[0],b.public_key,NULL));assert(wireguard_peer_init(&b,&b.peers[0],a.public_key,NULL));
    assert(wireguard_peer_init(&a,&a.peers[1],c.public_key,NULL));assert(wireguard_peer_init(&c,&c.peers[0],a.public_key,NULL));
    session(&a,&a.peers[0],&b,&b.peers[0]);session(&a,&a.peers[1],&c,&c.peers[0]);
    uint32_t old=transfer(&a.peers[0],&b.peers[0]);transfer(&b.peers[0],&a.peers[0]);transfer(&a.peers[1],&c.peers[0]);transfer(&c.peers[0],&a.peers[1]);
    tick=112000;session(&a,&a.peers[0],&b,&b.peers[0]);
    assert(transfer(&a.peers[0],&b.peers[0])!=old);
    transfer(&b.peers[0],&a.peers[0]);assert(get_peer_keypair_for_idx(&a.peers[0],old)!=NULL);
    transfer(&a.peers[1],&c.peers[0]);
    assert(get_peer_keypair_for_idx(&a.peers[1],old)==NULL);
    puts("Two independent WireGuard peers, rekey, replay rejection, previous-session lookup PASS");
}
