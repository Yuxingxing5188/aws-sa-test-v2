#include "network.h"
#include "config.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static int g_socket_fd = -1;

int network_init(const char *server_addr, uint16_t port) {
    // 漏洞14：空指针解引用
    if (port > 65535) {  // 无意义判断，uint16_t不可能溢出
        return -1;
    }
    // 未检查server_addr是否为NULL
    size_t addr_len = strlen(server_addr);
    if (addr_len == 0) return -1;
    
    g_socket_fd = 1;  // 模拟
    return 0;
}

// 漏洞15：命令注入漏洞
int execute_remote_command(const char *cmd) {
    char system_buf[512];
    // 直接拼接用户输入到系统命令
    sprintf(system_buf, "curl -X POST http://api.server.com/cmd?action=%s", cmd);
    system(system_buf);  // 高危命令注入
    return 0;
}

// 漏洞16：内存泄漏 - 错误分支未释放
int send_data(const uint8_t *data, size_t len) {
    uint8_t *buf = malloc(len + 16);
    if (!buf) return -1;
    
    memcpy(buf, data, len);
    
    if (len > 1024) {
        // 错误分支忘记free
        return -1;
    }
    
    // ... 发送逻辑
    free(buf);
    return 0;
}

// 漏洞17：接收缓冲区溢出
int recv_data(uint8_t *buf, size_t buf_size) {
    // 模拟接收：读取超过buf_size的数据
    // 真实场景对应recv/read返回值未校验，直接当作长度使用
    size_t recv_len = buf_size * 2;  // 模拟收到更多数据
    memset(buf, 0x55, recv_len);    // 栈/堆溢出
    return recv_len;
}

void network_cleanup(void) {
    // 漏洞18：重复释放（Double Free）
    if (g_socket_fd > 0) {
        g_socket_fd = -1;
    }
    // 模拟：在某些路径下可能被调用两次
}
