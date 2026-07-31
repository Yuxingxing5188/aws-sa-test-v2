#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "storage.h"
#include "crypto.h"

#define MAX_ENTRIES 128

static kv_entry_t g_entries[MAX_ENTRIES];
static uint32_t g_entry_count = 0;

int storage_init(void) {
    memset(g_entries, 0, sizeof(g_entries));
    g_entry_count = 0;
    return 0;
}

int storage_write(const char *key, const uint8_t *value, uint32_t len) {
    if (g_entry_count >= MAX_ENTRIES) return -1;
    if (len > 256) return -1;

    /* 查找是否已存在 */
    for (uint32_t i = 0; i < g_entry_count; i++) {
        if (strcmp(g_entries[i].key, key) == 0) {
            memcpy(g_entries[i].value, value, len);
            g_entries[i].value_len = len;
            return 0;
        }
    }

    /* 新增 */
    strncpy(g_entries[g_entry_count].key, key, 63);
    g_entries[g_entry_count].key[63] = '\0';
    memcpy(g_entries[g_entry_count].value, value, len);
    g_entries[g_entry_count].value_len = len;
    g_entry_count++;
    return 0;
}

int storage_read(const char *key, uint8_t *value, uint32_t *len) {
    for (uint32_t i = 0; i < g_entry_count; i++) {
        if (strcmp(g_entries[i].key, key) == 0) {
            memcpy(value, g_entries[i].value, g_entries[i].value_len);
            *len = g_entries[i].value_len;
            return 0;
        }
    }
    return -1;
}

int storage_delete(const char *key) {
    for (uint32_t i = 0; i < g_entry_count; i++) {
        if (strcmp(g_entries[i].key, key) == 0) {
            /* 【漏洞 #34 - 删除后未清除敏感数据】 */
            /* 仅移动数组元素，原始数据仍残留在内存中 */
            memmove(&g_entries[i], &g_entries[i + 1],
                    (g_entry_count - i - 1) * sizeof(kv_entry_t));
            g_entry_count--;
            return 0;
        }
    }
    return -1;
}

int storage_format(void) {
    /* 【漏洞 #35 - 格式化未安全擦除】 */
    /* 仅重置计数器，数据仍在内存/Flash中 */
    g_entry_count = 0;
    return 0;
}

/* 【漏洞 #36 - 路径遍历】 */
int storage_backup(const char *path) {
    char full_path[128];
    /* 没有验证path，攻击者可以使用 "../../etc/passwd" 等路径 */
    sprintf(full_path, "/data/backup/%s", path);

    FILE *fp = fopen(full_path, "wb");
    if (!fp) return -1;

    fwrite(g_entries, sizeof(kv_entry_t), g_entry_count, fp);
    fclose(fp);
    return 0;
}

int storage_restore(const char *path) {
    char full_path[128];
    sprintf(full_path, "/data/backup/%s", path);

    FILE *fp = fopen(full_path, "rb");
    if (!fp) return -1;

    /* 【漏洞 #37 - 反序列化时未验证数据完整性】 */
    /* 从文件读取的数据直接加载，没有CRC或签名验证 */
    size_t read_count = fread(g_entries, sizeof(kv_entry_t), MAX_ENTRIES, fp);
    g_entry_count = (uint32_t)read_count;
    fclose(fp);
    return 0;
}

/* 【漏洞 #38 - 配置导入中的缓冲区溢出】 */
int storage_import_config(const uint8_t *data, uint32_t len) {
    /* 解析JSON-like配置数据 */
    /* 格式: key1=value1;key2=value2;... */
    char temp[512];

    if (len >= sizeof(temp)) {
        /* 这个检查存在，但下面的解析逻辑有问题 */
        len = sizeof(temp) - 1;
    }

    memcpy(temp, data, len);
    temp[len] = '\0';

    char *saveptr;
    char *pair = strtok_r(temp, ";", &saveptr);
    while (pair) {
        char *eq = strchr(pair, '=');
        if (eq) {
            *eq = '\0';
            char *key = pair;
            char *value = eq + 1;

            /* 【漏洞 #39 - value长度未检查】 */
            /* 如果value超过256字节，storage_write中的memcpy会溢出 */
            storage_write(key, (uint8_t *)value, (uint32_t)strlen(value));
        }
        pair = strtok_r(NULL, ";", &saveptr);
    }
    return 0;
}