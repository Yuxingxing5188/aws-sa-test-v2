#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <stddef.h>

void copy_string(char *dest, const char *src);
int parse_number(const char *str);
void safe_memset(void *ptr, int value, size_t len);
char* format_log(const char *fmt, ...);
uint16_t calculate_checksum(const uint8_t *data, size_t len);

#endif
