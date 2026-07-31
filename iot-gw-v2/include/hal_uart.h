#ifndef HAL_UART_H
#define HAL_UART_H

#include <stdint.h>
#include <stddef.h>

void hal_uart_init(uint32_t baudrate);
void hal_uart_send(const uint8_t *data, size_t len);
size_t hal_uart_recv(uint8_t *buf, size_t buf_size);
void hal_uart_isr_handler(void);

#endif
