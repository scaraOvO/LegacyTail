#pragma once
#include <stdio.h>
/* Do not log key material. */
#define ESP_LOGI(tag,...) ((void)(tag))
#define ESP_LOGD(tag,...) ((void)(tag))
#define ESP_LOGE(tag,...) do {fprintf(stderr,"%s: ",tag);fprintf(stderr,__VA_ARGS__);fputc('\n',stderr);}while(0)
