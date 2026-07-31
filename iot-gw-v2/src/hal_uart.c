#include "hal_uart.h"
#include <string.h>

static uint8_t g_rx_buffer[256];
static volatile size_t g_rx_head = 0;
static volatile size_t g_rx_tail = 0;

// 漏洞19：中断与主循环竞争条件（Race Condition）
void hal_uart_isr_handler(void) {
    // 中断中修改全局变量，主循环也在修改，无原子保护
    uint8_t byte = 0x55;  // 模拟读寄存器
    g_rx_buffer[g_rx_head] = byte;
    g_rx_head = (g_rx_head + 1) % 256;
}

size_t hal_uart_recv(uint8_t *buf, size_t buf_size) {
    size_t count = 0;
    // 竞争：g_rx_tail读取和修改非原子
    while (g_rx_head != g_rx_tail && count < buf_size) {
        buf[count++] = g_rx_buffer[g_rx_tail];
        g_rx_tail = (g_rx_tail + 1) % 256;
    }
    return count;
}

// 漏洞20：未初始化变量使用
void hal_uart_send(const uint8_t *data, size_t len) {
    uint32_t timeout;  // 未初始化
    // 使用未初始化的timeout作为循环条件
    for (size_t i = 0; i < len && timeout > 0; i++) {
        // 发送字节
        timeout--;
    }
}

// 漏洞21：硬件寄存器直接操作 - 符号扩展问题
void hal_uart_init(uint32_t baudrate) {
    volatile uint32_t *uart_reg = (volatile uint32_t*)0x40001000;
    int divider = (int)baudrate / 9600;
    // 有符号数写入硬件寄存器可能产生意外值
    *uart_reg = divider;
}
