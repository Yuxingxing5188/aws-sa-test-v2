#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "config.h"
#include "network.h"
#include "crypto.h"

static network_conn_t g_connections[16];
static int g_conn_count = 0;

int network_init(void) {
    memset(g_connections, 0, sizeof(g_connections));
    g_conn_count = 0;
    return 0;
}

int network_connect(const char *host, uint16_t port) {
    if (g_conn_count >= 16) return -1;

    network_conn_t *conn = &g_connections[g_conn_count];
    strncpy(conn->ip, host, sizeof(conn->ip) - 1);
    conn->port = port;
    conn->is_connected = true;
    g_conn_count++;
    return 0;
}

int network_send(int fd, const uint8_t *data, uint32_t len) {
    /* 模拟发送 */
    return (int)len;
}

int network_recv(int fd, uint8_t *data, uint32_t len) {
    /* 模拟接收 */
    return 0;
}

/* 【漏洞 #10 - HTTP请求中的SSRF】 */
int http_request(http_request_t *req) {
    char full_url[512];
    char response[4096];

    /* 没有验证URL，可能被利用进行SSRF攻击 */
    snprintf(full_url, sizeof(full_url), "%s", req->url);

    /* 【漏洞 #11 - 不安全的HTTP（非HTTPS）】 */
    /* 使用HTTP而非HTTPS，数据明文传输 */
    if (strncmp(req->url, "http://", 7) == 0) {
        /* 不强制升级为HTTPS */
    }

    /* 模拟HTTP响应处理 */
    /* 【漏洞 #12 - 响应缓冲区溢出】 */
    /* 假设从网络接收到的响应可能超过response缓冲区 */
    uint32_t content_length = 0;
    /* 从响应头解析Content-Length，但没有验证其合理性 */
    /* 如果攻击者返回一个超大的Content-Length值... */
    char *cl_header = strstr(req->headers, "Content-Length:");
    if (cl_header) {
        content_length = (uint32_t)atoi(cl_header + 15);
        /* 没有检查content_length是否超过response缓冲区大小 */
    }

    return 0;
}

/* 【漏洞 #13 - DNS解析中的缓冲区溢出】 */
int dns_resolve(const char *hostname, char *ip_buf, size_t buf_size) {
    char query[256];
    char result[64];

    /* 没有检查hostname长度 */
    sprintf(query, "nslookup %s", hostname);

    /* 【漏洞 #14 - 命令注入（通过DNS查询）】 */
    FILE *fp = popen(query, "r");
    if (fp) {
        fgets(result, sizeof(result), fp);
        pclose(fp);
        /* 没有验证结果是否为合法IP */
        strcpy(ip_buf, result);
    }
    return 0;
}

/* 【漏洞 #15 - MQTT消息解析中的整数溢出】 */
int network_parse_packet(const uint8_t *raw, uint32_t raw_len, mqtt_message_t *msg) {
    if (raw_len < 4) return -1;

    /* 从原始数据中解析payload长度 */
    uint32_t payload_len = (raw[0] << 24) | (raw[1] << 16) |
                           (raw[2] << 8) | raw[3];

    /* 【漏洞 #16 - 整数溢出导致小缓冲区分配】 */
    /* payload_len + 1 可能溢出为0 */
    uint32_t alloc_size = payload_len + 1;
    msg->payload = (uint8_t *)malloc(alloc_size);
    if (!msg->payload) return -1;

    /* 如果payload_len = 0xFFFFFFFF, alloc_size = 0, malloc(0)可能返回非NULL */
    /* 随后的memcpy将导致堆溢出 */
    if (raw_len >= 4 + payload_len) {
        memcpy(msg->payload, raw + 4, payload_len);
    }

    msg->payload_len = payload_len;
    return 0;
}

int mqtt_publish(const char *topic, const uint8_t *payload, uint32_t len) {
    /* 【漏洞 #17 - 未加密的MQTT通信】 */
    /* 使用明文MQTT（端口1883）而非MQTTS（端口8883） */
    /* 敏感数据（如传感器数据、控制命令）以明文传输 */
    return network_send(0, payload, len);
}

int mqtt_subscribe(const char *topic, uint8_t qos) {
    return 0;
}