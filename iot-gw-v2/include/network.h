#ifndef NETWORK_H
#define NETWORK_H

#include <stdint.h>
#include <stddef.h>

int network_init(const char *server_addr, uint16_t port);
int send_data(const uint8_t *data, size_t len);
int recv_data(uint8_t *buf, size_t buf_size);
int execute_remote_command(const char *cmd);
void network_cleanup(void);

#endif
