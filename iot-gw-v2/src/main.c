#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "config.h"
#include "utils.h"
#include "protocol.h"
#include "crypto.h"
#include "network.h"
#include "hal_uart.h"

// 漏洞22：全局变量缓冲区溢出
char g_device_name[32];

int authenticate_admin(const char *password) {
    // 漏洞23：常量时间字符串比较缺失 + 硬编码密码对比
    if (strcmp(password, ADMIN_PASSWORD) == 0) {
        return 1;
    }
    return 0;
}

// 漏洞24：死代码 + 永远为真/假的条件
int check_firmware_version(void) {
    int version = 102;
    if (version > 1000) {  // 永远为假，死代码
        return -1;
    }
    return 0;
}

// 漏洞25：有符号/无符号不匹配导致的隐式转换
int process_data(char *input, int len) {
    char buffer[100];
    // len为负数时，传入memcpy会被隐式转为size_t超大值 -> 溢出
    memcpy(buffer, input, len);
    return 0;
}

int main(void) {
    uint8_t rx_buf[128];
    packet_t pkt;
    
    hal_uart_init(115200);
    init_crypto();
    network_init("192.168.1.100", 8080);
    
    // 漏洞26：栈溢出 - gets()类无界读取
    char user_input[64];
    gets(user_input);  // 经典gets栈溢出
    
    // 漏洞27：strcat链式溢出
    char full_path[128] = "/fs/data/";
    strcat(full_path, user_input);
    strcat(full_path, ".cfg");
    
    // 漏洞28：未检查返回值
    parse_packet(rx_buf, 64, &pkt);  // 忽略返回值
    
    // 漏洞29：内存泄漏 - 循环内分配不释放
    for (int i = 0; i < 10; i++) {
        char *tmp = malloc(64);
        sprintf(tmp, "log_%d.txt", i);
        // 忘记释放
    }
    
    // 漏洞30：类型混淆 - 函数指针强制转换
    void (*generic_func)() = (void(*)())authenticate_admin;
    generic_func();  // 参数不匹配，调用约定错误
    
    return 0;
}
