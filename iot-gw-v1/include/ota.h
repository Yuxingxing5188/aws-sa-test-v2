#ifndef OTA_H
#define OTA_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint32_t version;
    uint32_t size;
    uint32_t crc32;
    uint8_t  signature[256];
    char     device_model[32];
} ota_header_t;

typedef enum {
    OTA_STATE_IDLE = 0,
    OTA_STATE_DOWNLOADING,
    OTA_STATE_VERIFYING,
    OTA_STATE_INSTALLING,
    OTA_STATE_COMPLETE,
    OTA_STATE_ERROR
} ota_state_t;

int ota_init(void);
int ota_start_update(const char *url);
int ota_download_chunk(const char *url, uint32_t offset, uint8_t *buf, uint32_t size);
int ota_verify_image(const uint8_t *image, uint32_t size, const ota_header_t *header);
int ota_install(const uint8_t *image, uint32_t size);
int ota_rollback(void);
ota_state_t ota_get_state(void);

#endif /* OTA_H */