#include "protocol.h"
#include "utils.h"
#include <string.h>
#include <stdlib.h>

// 漏洞6：整数下溢 + 堆溢出
int parse_packet(const uint8_t *raw_data, size_t raw_len, packet_t *packet) {
    if (raw_len < PACKET_HEADER_SIZE) return -1;
    
    packet->cmd = (raw_data[0] << 8) | raw_data[1];
    packet->length = (raw_data[2] << 8) | raw_data[3];
    
    // 漏洞：length可能大于raw_len - 4，且未校验
    // 当length为0xFFFF时，raw_len - packet->length 下溢
    memcpy(packet->payload, raw_data + PACKET_HEADER_SIZE, packet->length);
    return 0;
}

// 漏洞7：命令处理数组越界（查表法越界）
static int (*cmd_handlers[])(const uint8_t*, size_t) = {
    NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL
};

int process_command(uint16_t cmd, const uint8_t *data, size_t len) {
    // cmd未做范围校验，越界访问函数指针表
    if (cmd_handlers[cmd]) {
        return cmd_handlers[cmd](data, len);
    }
    return -1;
}

// 漏洞8：固件更新 - 魔术字校验绕过 + 缓冲区溢出
int handle_firmware_update(const uint8_t *data, size_t len) {
    char version_str[32];
    uint32_t firmware_size;
    
    if (len < 8) return -1;
    
    // 仅校验前4字节魔术字，未校验整体签名
    if (memcmp(data, "FWUP", 4) != 0) return -1;
    
    firmware_size = *(uint32_t*)(data + 4);  // 未对齐访问（部分架构崩溃）
    
    // 固件大小未校验，直接拷贝导致溢出
    memcpy(version_str, data + 8, firmware_size);
    
    // 漏洞9：释放后重用（Use-After-Free）
    char *buf = malloc(256);
    strcpy(buf, version_str);
    free(buf);
    // UAF：释放后继续使用
    if (buf[0] == 'V') {
        return 0;
    }
    return 0;
}
