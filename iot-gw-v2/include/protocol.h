#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#define PACKET_HEADER_SIZE 4
#define MAX_PAYLOAD_SIZE 512

typedef struct {
    uint16_t cmd;
    uint16_t length;
    uint8_t  payload[MAX_PAYLOAD_SIZE];
} packet_t;

int parse_packet(const uint8_t *raw_data, size_t raw_len, packet_t *packet);
int process_command(uint16_t cmd, const uint8_t *data, size_t len);
int handle_firmware_update(const uint8_t *data, size_t len);

#endif
