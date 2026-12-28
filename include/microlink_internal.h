#ifndef LEGACYTAIL_NOISE_H
#define LEGACYTAIL_NOISE_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#define ML_CTRL_PROTOCOL_VER 131
#define ML_H2_BUFFER_SIZE 65535
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL (-1)
#define ESP_ERR_INVALID_MAC (-2)
typedef struct {
    uint8_t h[32], ck[32], local_static_private[32], local_static_public[32];
    uint8_t local_ephemeral_private[32], local_ephemeral_public[32], remote_static_public[32];
    uint8_t tx_key[32], rx_key[32];
    uint64_t tx_nonce, rx_nonce;
    bool handshake_complete;
} ml_noise_state_t;
void ml_noise_init(ml_noise_state_t *, const uint8_t *,const uint8_t *,const uint8_t *);
esp_err_t ml_noise_write_msg1(ml_noise_state_t *,uint8_t *,size_t *);
esp_err_t ml_noise_read_msg2(ml_noise_state_t *,const uint8_t *,size_t);
esp_err_t ml_noise_encrypt(const uint8_t *,uint64_t,const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *);
esp_err_t ml_noise_decrypt(const uint8_t *,uint64_t,const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *);
int ml_h2_build_headers_frame(uint8_t *,size_t,const char *,const char *,const char *,const char *,uint32_t,bool);
int ml_h2_build_data_frame(uint8_t *,size_t,const uint8_t *,size_t,uint32_t,bool);
int ml_h2_build_preface(uint8_t *,size_t);
int ml_h2_build_settings_ack(uint8_t *,size_t);
int ml_h2_build_window_update(uint8_t *,size_t,uint32_t,uint32_t);
#endif
