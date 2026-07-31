#ifndef STORAGE_H
#define STORAGE_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char key[64];
    uint8_t value[256];
    uint32_t value_len;
    uint32_t flags;
} kv_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t entry_count;
    uint32_t crc;
} storage_header_t;

int storage_init(void);
int storage_write(const char *key, const uint8_t *value, uint32_t len);
int storage_read(const char *key, uint8_t *value, uint32_t *len);
int storage_delete(const char *key);
int storage_format(void);
int storage_backup(const char *path);
int storage_restore(const char *path);
int storage_import_config(const uint8_t *data, uint32_t len);

#endif /* STORAGE_H */