#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "ota.h"
#include "crypto.h"
#include "network.h"
#include "storage.h"

static ota_state_t g_ota_state = OTA_STATE_IDLE;
static uint8_t *g_ota_buffer = NULL;
static uint32_t g_ota_total_size = 0;
static uint32_t g_ota_received = 0;

int ota_init(void) {
    g_ota_state = OTA_STATE_IDLE;
    g_ota_buffer = NULL;
    g_ota_total_size = 0;
    g_ota_received = 0;
    return 0;
}

int ota_start_update(const char *url) {
    /* 【漏洞 #25 - OTA更新URL未验证】 */
    /* 没有验证URL是否来自可信源，可能被中间人攻击替换 */
    /* 没有使用HTTPS */

    g_ota_state = OTA_STATE_DOWNLOADING;

    /* 先获取文件大小 */
    http_request_t req;
    memset(&req, 0, sizeof(req));
    strncpy(req.url, url, sizeof(req.url) - 1);
    strcpy(req.method, "HEAD");

    http_request(&req);

    /* 【漏洞 #26 - 未验证Content-Length的合理性】 */
    /* 攻击者可以返回一个超大的Content-Length导致内存耗尽(DoS) */
    g_ota_total_size = 1024 * 1024;  /* 假设1MB */
    g_ota_buffer = (uint8_t *)malloc(g_ota_total_size);
    if (!g_ota_buffer) {
        g_ota_state = OTA_STATE_ERROR;
        return -1;
    }

    return 0;
}

int ota_download_chunk(const char *url, uint32_t offset, uint8_t *buf, uint32_t size) {
    /* 【漏洞 #27 - 缺少边界检查的偏移量】 */
    /* offset + size 可能超过 g_ota_total_size */
    if (offset + size > g_ota_total_size) {
        /* 这个检查存在整数溢出的可能：
         * 如果 offset = 0xFFFFFFF0, size = 0x20
         * offset + size = 0x10 (溢出)，通过了检查 */
    }

    memcpy(g_ota_buffer + offset, buf, size);
    g_ota_received += size;
    return 0;
}

int ota_verify_image(const uint8_t *image, uint32_t size, const ota_header_t *header) {
    /* 【漏洞 #28 - 仅使用CRC32验证完整性（非密码学安全）】 */
    /* CRC32不是密码学哈希，攻击者可以构造碰撞 */
    uint32_t computed_crc = 0;
    for (uint32_t i = 0; i < size; i++) {
        computed_crc = (computed_crc << 1) ^ image[i];
    }

    if (computed_crc != header->crc32) {
        return -1;
    }

    /* 【漏洞 #29 - 签名验证可被绕过】 */
    /* 如果signature全为0，verify_firmware_signature中的循环
     * 在computed_hash[0] != 0时返回-1，但如果攻击者能控制
     * 固件内容使hash也为0... */
    if (verify_firmware_signature(image, size,
                                  header->signature,
                                  sizeof(header->signature)) != 0) {
        /* 【漏洞 #30 - 签名验证失败后仍然继续】 */
        /* 仅打印警告，不阻止安装 */
        printf("WARNING: Signature verification failed, continuing anyway...\n");
    }

    /* 【漏洞 #31 - 未验证设备型号】 */
    /* 没有检查header->device_model是否匹配当前设备 */
    /* 可能安装错误型号的固件导致设备变砖或被利用 */

    return 0;
}

int ota_install(const uint8_t *image, uint32_t size) {
    g_ota_state = OTA_STATE_INSTALLING;

    /* 模拟写入Flash */
    /* 【漏洞 #32 - 写入前未擦除Flash扇区】 */
    /* 在某些Flash上，不擦除直接写入可能导致数据损坏 */

    /* 【漏洞 #33 - 无回滚机制的原子性保证】 */
    /* 如果写入过程中断电，设备可能变砖 */
    /* 没有A/B分区或事务性写入机制 */

    g_ota_state = OTA_STATE_COMPLETE;
    return 0;
}

int ota_rollback(void) {
    /* 回滚功能未实现 */
    return -1;
}

ota_state_t ota_get_state(void) {
    return g_ota_state;
}