#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"

/* 【漏洞 #69 - 不安全的字符串拼接（日志注入）】 */
void log_message(const char *level, const char *module, const char *message) {
    char log_buf[LOG_BUFFER_SIZE];
    char timestamp[32];
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);

    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);

    /* 【漏洞 #70 - 格式化字符串漏洞】 */
    /* 如果message包含%s、%n等格式说明符，将导致未定义行为 */
    snprintf(log_buf, sizeof(log_buf), "[%s] [%s] [%s] %s\n",
             timestamp, level, module, message);

    /* 更危险的用法： */
    /* printf(message);  ← 如果直接这样用就是格式化字符串漏洞 */
    /* 这里用snprintf相对安全，但message中的%n仍可能在某些实现中造成问题 */

    printf("%s", log_buf);

#if VERBOSE_LOGGING
    /* 【漏洞 #71 - 详细日志泄露敏感信息】 */
    /* 在调试模式下，可能将密码、密钥等敏感信息写入日志 */
    fprintf(stderr, "DEBUG: %s - %s\n", module, message);
#endif
}

/* 【漏洞 #72 - 不安全的内存比较（用于安全敏感场景）】 */
int secure_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    /* 这个实现看起来是常量时间的，但有编译器优化问题 */
    /* 编译器可能将循环优化为提前退出的形式 */
    int result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result;
    /* 应该使用 volatile 或编译器屏障防止优化 */
}

/* 【漏洞 #73 - 递归无深度限制（栈溢出）】 */
int parse_nested_config(const char *data, uint32_t len, int depth) {
    /* 没有深度限制，恶意构造的深度嵌套数据可导致栈溢出 */
    if (len < 2) return 0;

    if (data[0] == '{') {
        /* 递归解析嵌套结构 */
        return parse_nested_config(data + 1, len - 2, depth + 1) + 1;
    }

    return 0;
}

/* 【漏洞 #74 - 不安全的类型转换】 */
uint16_t safe_add_u16(uint16_t a, uint16_t b) {
    /* 没有溢出检查 */
    return a + b;  /* 可能静默溢出 */
}

/* 【漏洞 #75 - 符号扩展问题】 */
int process_sensor_value(int8_t raw_value) {
    /* raw_value是有符号的，范围-128到127 */
    /* 当raw_value为负数时，转换为uint16_t会产生意外的大值 */
    uint16_t unsigned_val = (uint16_t)raw_value;

    /* 如果raw_value = -1 (0xFF)，unsigned_val = 65535 */
    /* 这可能导致后续逻辑错误 */
    if (unsigned_val > 1000) {
        /* 这个分支在raw_value为负数时会被意外触发 */
        return -1;  /* 错误地报告为无效值 */
    }

    return (int)unsigned_val;
}

/* 【漏洞 #76 - 不安全的strtok使用（非线程安全）】 */
char *get_config_value(const char *config, const char *key) {
    static char result[256];  /* 静态缓冲区，非线程安全 */
    char *config_copy = strdup(config);
    if (!config_copy) return NULL;

    char *saveptr;
    char *line = strtok_r(config_copy, "\n", &saveptr);
    while (line) {
        char *eq = strchr(line, '=');
        if (eq && strncmp(line, key, (size_t)(eq - line)) == 0) {
            strncpy(result, eq + 1, sizeof(result) - 1);
            result[sizeof(result) - 1] = '\0';
            free(config_copy);
            return result;
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }

    free(config_copy);
    return NULL;
}

/* 【漏洞 #77 - 看门狗喂狗逻辑缺陷】 */
void watchdog_feed(void) {
    /* 在主循环中无条件喂狗 */
    /* 即使系统处于异常状态（如死循环、数据损坏），也会喂狗 */
    /* 看门狗无法检测到系统故障 */

    /* 应该只在系统正常运行时喂狗 */
    /* 例如：检查关键数据结构的完整性后再喂狗 */

    /* 模拟喂狗 */
    volatile uint32_t *wdt_reg = (volatile uint32_t *)0x40003000;
    *wdt_reg = 0x5555;
    *wdt_reg = 0xAAAA;
}

/* 【漏洞 #78 - 中断处理中访问共享资源无保护】 */
static volatile uint32_t g_shared_counter = 0;
static uint8_t g_shared_buffer[256];

void timer_interrupt_handler(void) {
    /* 在中断中直接修改共享数据，没有临界区保护 */
    g_shared_counter++;

    /* 在中断中进行耗时操作（不应该） */
    memset(g_shared_buffer, 0, sizeof(g_shared_buffer));
}

void main_loop_read_counter(void) {
    /* 主循环读取共享计数器，可能被中断打断导致读取到不一致的值 */
    uint32_t count = g_shared_counter;
    /* 在32位系统上，如果counter是64位的，读取可能不是原子的 */
    /* 即使是32位，在某些架构上也可能有问题 */
}