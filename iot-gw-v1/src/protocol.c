#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "protocol.h"
#include "network.h"
#include "storage.h"
#include "auth.h"
#include "ota.h"

/* 【漏洞 #59 - 协议解析中的字节序问题】 */
int protocol_parse(const uint8_t *data, uint32_t len,
                   protocol_header_t *header, uint8_t **payload) {
    if (len < sizeof(protocol_header_t)) return -1;

    memcpy(header, data, sizeof(protocol_header_t));

    /* 【漏洞 #60 - 未验证magic和version】 */
    /* 没有检查header->magic == PROTOCOL_MAGIC */
    /* 没有检查header->version是否受支持 */

    /* 【漏洞 #61 - payload_len未验证（整数溢出）】 */
    /* payload_len是uint16_t，但len是uint32_t */
    /* 如果payload_len被篡改为一个很大的值... */
    uint32_t expected_len = sizeof(protocol_header_t) + header->payload_len;

    /* 这个检查在payload_len接近UINT16_MAX时可能不够 */
    if (len < expected_len) return -1;

    *payload = (uint8_t *)(data + sizeof(protocol_header_t));
    return 0;
}

int protocol_build(uint8_t msg_type, const uint8_t *payload, uint16_t payload_len,
                   uint8_t *out_buf, uint32_t out_buf_size) {
    protocol_header_t header;
    header.magic = PROTOCOL_MAGIC;
    header.version = PROTOCOL_VERSION;
    header.msg_type = msg_type;
    header.payload_len = payload_len;
    header.sequence = 0;

    /* 【漏洞 #62 - 校验和算法不安全】 */
    /* 简单的加法校验和，容易被篡改 */
    uint32_t checksum = 0;
    for (uint16_t i = 0; i < payload_len; i++) {
        checksum += payload[i];
    }
    header.checksum = checksum;

    uint32_t total_len = sizeof(protocol_header_t) + payload_len;
    if (total_len > out_buf_size) return -1;

    memcpy(out_buf, &header, sizeof(header));
    memcpy(out_buf + sizeof(header), payload, payload_len);
    return (int)total_len;
}

/* 【漏洞 #63 - 命令处理中的命令注入】 */
int protocol_handle_command(const uint8_t *cmd_data, uint32_t cmd_len) {
    char cmd_str[MAX_CMD_LEN];
    char result[512];

    if (cmd_len >= MAX_CMD_LEN) {
        cmd_len = MAX_CMD_LEN - 1;
    }

    memcpy(cmd_str, cmd_data, cmd_len);
    cmd_str[cmd_len] = '\0';

    /* 解析命令格式: "CMD:<command>:<args>" */
    if (strncmp(cmd_str, "CMD:", 4) == 0) {
        char *command = cmd_str + 4;
        char *args = strchr(command, ':');
        if (args) {
            *args = '\0';
            args++;
        }

        /* 【漏洞 #64 - 危险的命令白名单不完整】 */
        if (strcmp(command, "reboot") == 0) {
            system("reboot");
        } else if (strcmp(command, "diag") == 0) {
            /* 【漏洞 #65 - 通过diag命令执行任意命令】 */
            char diag_cmd[256];
            sprintf(diag_cmd, "diagnostic_tool %s", args ? args : "");
            system(diag_cmd);
        } else if (strcmp(command, "log") == 0) {
            /* 【漏洞 #66 - 日志注入】 */
            /* args直接写入日志，可能注入伪造的日志条目 */
            printf("[LOG] %s\n", args ? args : "");
        } else if (strcmp(command, "config") == 0) {
            /* 【漏洞 #67 - 通过协议远程修改配置无认证】 */
            /* 没有检查发送者是否有权限修改配置 */
            if (args) {
                storage_write("remote_config", (uint8_t *)args, (uint32_t)strlen(args));
            }
        }
    }

    return 0;
}

int protocol_dispatch(const uint8_t *data, uint32_t len) {
    protocol_header_t header;
    uint8_t *payload = NULL;

    if (protocol_parse(data, len, &header, &payload) != 0) {
        return -1;
    }

    switch (header.msg_type) {
        case MSG_TYPE_DATA:
            /* 处理传感器数据 */
            break;
        case MSG_TYPE_CMD:
            protocol_handle_command(payload, header.payload_len);
            break;
        case MSG_TYPE_CONFIG:
            storage_import_config(payload, header.payload_len);
            break;
        case MSG_TYPE_AUTH:
            /* 【漏洞 #68 - 认证消息未加密】 */
            /* 认证凭据以明文在协议中传输 */
            break;
        case MSG_TYPE_OTA:
            /* 触发OTA更新 */
            break;
        default:
            break;
    }

    return 0;
}