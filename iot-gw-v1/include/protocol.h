#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

#define PROTOCOL_MAGIC      0x494F5447  /* "IOTG" */
#define PROTOCOL_VERSION    2

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  version;
    uint8_t  msg_type;
    uint16_t payload_len;
    uint32_t sequence;
    uint32_t checksum;
} protocol_header_t;

typedef enum {
    MSG_TYPE_DATA = 0x01,
    MSG_TYPE_CMD = 0x02,
    MSG_TYPE_ACK = 0x03,
    MSG_TYPE_ERROR = 0x04,
    MSG_TYPE_CONFIG = 0x05,
    MSG_TYPE_AUTH = 0x06,
    MSG_TYPE_OTA = 0x07
} msg_type_t;

int protocol_parse(const uint8_t *data, uint32_t len, protocol_header_t *header, uint8_t **payload);
int protocol_build(uint8_t msg_type, const uint8_t *payload, uint16_t payload_len,
                   uint8_t *out_buf, uint32_t out_buf_size);
int protocol_handle_command(const uint8_t *cmd_data, uint32_t cmd_len);
int protocol_dispatch(const uint8_t *data, uint32_t len);

#endif /* PROTOCOL_H */