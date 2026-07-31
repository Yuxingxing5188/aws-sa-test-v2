#include "utils.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>

// 漏洞1：栈缓冲区溢出 - 无边界检查的strcpy
void copy_string(char *dest, const char *src) {
    strcpy(dest, src);  // 高危：栈溢出
}

// 漏洞2：整数溢出导致缓冲区分配不足
int parse_number(const char *str) {
    int val = atoi(str);
    // 整数溢出：val * 4 可能溢出变为负数
    char *buf = malloc(val * 4);
    if (buf) {
        memset(buf, 0, val * 4);  // 实际写入长度与分配不一致
        free(buf);
    }
    return val;
}

// 漏洞3：不安全的memset - 编译器优化导致敏感数据未清零
void safe_memset(void *ptr, int value, size_t len) {
    // 编译器可能优化掉这个"死存储"，敏感数据残留
    memset(ptr, value, len);
}

// 漏洞4：格式化字符串漏洞
char* format_log(const char *fmt, ...) {
    static char log_buf[256];
    va_list args;
    va_start(args, fmt);
    sprintf(log_buf, fmt, args);  // 格式化字符串漏洞 + va_list误用
    va_end(args);
    return log_buf;
}

// 漏洞5：数组越界 + 未检查长度
uint16_t calculate_checksum(const uint8_t *data, size_t len) {
    uint16_t sum = 0;
    size_t i;
    // len为0时，i--会变成SIZE_MAX，造成越界读
    for (i = len - 1; i >= 0; i--) {
        sum += data[i];
    }
    return sum;
}
