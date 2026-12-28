#define main legacy_main
#include "../src/main.c"
#undef main
#include <assert.h>
int main(void){
    cJSON *initial=cJSON_Parse("{\"Node\":{\"ID\":1,\"Key\":\"self\",\"Addresses\":[\"100.64.1.2/32\"],\"HomeDERP\":901},\"PeersChanged\":[{\"ID\":2,\"Key\":\"b\",\"Addresses\":[\"100.64.1.3/32\"],\"HomeDERP\":901}],\"PacketFilters\":{\"base\":[]}}");
    const char *s[]={"{\"KeepAlive\":true}","{\"PeersChangedPatch\":[{\"NodeID\":2,\"Online\":true}]}","{\"PeersChanged\":[{\"ID\":2,\"Key\":\"b\",\"Addresses\":[\"100.64.1.3/32\"],\"HomeDERP\":901,\"Endpoints\":[\"192.168.1.2:41641\"]}]}","{\"PeersRemoved\":[2]}","{\"PeersChangedPatch\":[{\"NodeID\":2,\"DERPRegion\":5}]}","{\"PeersChanged\":[{\"ID\":2,\"Key\":\"changed\",\"Addresses\":[\"100.64.1.3/32\"],\"HomeDERP\":901}]}","{\"PacketFilters\":{\"base\":[{}]}}","{\"TKAInfo\":{}}","{\"Node\":{\"ID\":1,\"Key\":\"self\",\"Addresses\":[\"100.64.1.4/32\"],\"HomeDERP\":901}}"};
    for(unsigned i=0;i<sizeof(s)/sizeof(s[0]);i++){cJSON *j=cJSON_Parse(s[i]);assert(route_map_changed(initial,j)==(i>=3));cJSON_Delete(j);}
    cJSON_Delete(initial);puts("Control keepalive and endpoint-only changes retained; revoked peers, key, region, policy and local IP changes trigger refresh PASS");
}
