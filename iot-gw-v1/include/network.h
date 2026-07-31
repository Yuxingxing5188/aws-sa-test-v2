#ifndef NETWORK_H
#define NETWORK_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char ip[16];
    uint16_t port;
    int socket_fd;
    bool is_connected;
    uint8_t rx_buffer[2048];
    uint8_t tx_buffer[2048];
} network_conn_t;

typedef struct {
    char url[256];
    char method[16];
    char headers[512];
    char body[1024];
    int status_code;
} http_request_t;

typedef struct {
    char topic[128];
    uint8_t *payload;
    uint32_t payload_len;
    uint8_t qos;
} mqtt_message_t;

int network_init(void);
int network_connect(const char *host, uint16_t port);
int network_send(int fd, const uint8_t *data, uint32_t len);
int network_recv(int fd, uint8_t *data, uint32_t len);
int http_request(http_request_t *req);
int mqtt_publish(const char *topic, const uint8_t *payload, uint32_t len);
int mqtt_subscribe(const char *topic, uint8_t qos);
int dns_resolve(const char *hostname, char *ip_buf, size_t buf_size);
int network_parse_packet(const uint8_t *raw, uint32_t raw_len, mqtt_message_t *msg);

#endif /* NETWORK_H */