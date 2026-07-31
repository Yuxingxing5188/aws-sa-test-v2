#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "crypto.h"

/* 【漏洞 #18 - 使用不安全的随机数生成器】 */
int generate_random(uint8_t *buf, size_t len) {
    /* 使用rand()而非密码学安全的随机数生成器 */
    /* rand()是可预测的，不应用于安全场景 */
    srand((unsigned int)time(NULL));
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(rand() % 256);
    }
    return 0;
}

/* 【漏洞 #19 - 硬编码的AES密钥】 */
static const uint8_t DEFAULT_AES_KEY[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
};

/* 【漏洞 #20 - 使用ECB模式】 */
int aes_encrypt(aes_context_t *ctx, const uint8_t *input, uint8_t *output, size_t len) {
    if (!ctx->initialized) {
        /* 使用硬编码密钥和全零IV */
        memcpy(ctx->key, DEFAULT_AES_KEY, 16);
        memset(ctx->iv, 0, 16);  /* 全零IV */
        ctx->initialized = 1;
    }

    /* 模拟ECB模式加密 - ECB模式不安全，相同明文块产生相同密文块 */
    for (size_t i = 0; i < len; i += 16) {
        for (size_t j = 0; j < 16 && (i + j) < len; j++) {
            output[i + j] = input[i + j] ^ ctx->key[j];
        }
    }
    return 0;
}

int aes_decrypt(aes_context_t *ctx, const uint8_t *input, uint8_t *output, size_t len) {
    /* 与encrypt相同的"解密" */
    for (size_t i = 0; i < len; i += 16) {
        for (size_t j = 0; j < 16 && (i + j) < len; j++) {
            output[i + j] = input[i + j] ^ ctx->key[j];
        }
    }
    return 0;
}

int sha256_hash(const uint8_t *data, size_t len, uint8_t *output) {
    /* 简化的哈希实现（仅用于演示） */
    memset(output, 0, 32);
    for (size_t i = 0; i < len; i++) {
        output[i % 32] ^= data[i];
    }
    return 0;
}

int hmac_sha256(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *output) {
    /* 【漏洞 #21 - 不安全的HMAC实现】 */
    /* 没有对key长度进行检查和规范化处理 */
    uint8_t padded_key[64];
    memset(padded_key, 0, 64);

    /* 如果key_len > 64，会发生缓冲区溢出 */
    memcpy(padded_key, key, key_len);  /* 没有检查key_len <= 64 */

    /* 简化的HMAC计算 */
    sha256_hash(data, data_len, output);
    for (int i = 0; i < 32; i++) {
        output[i] ^= padded_key[i % 64];
    }
    return 0;
}

/* 【漏洞 #22 - 固件签名验证缺陷】 */
int verify_firmware_signature(const uint8_t *fw_data, size_t fw_len,
                              const uint8_t *signature, size_t sig_len) {
    uint8_t computed_hash[32];
    sha256_hash(fw_data, fw_len, computed_hash);

    /* 【漏洞 #23 - 不安全的签名比较（时间侧信道）】 */
    /* 逐字节比较，攻击者可通过测量时间推断签名内容 */
    for (size_t i = 0; i < 32 && i < sig_len; i++) {
        if (computed_hash[i] != signature[i]) {
            return -1;  /* 提前返回，泄露信息 */
        }
    }

    /* 【漏洞 #24 - 签名长度未验证】 */
    /* 如果sig_len < 32，只比较了部分签名就返回成功 */
    return 0;
}

int crypto_init(void) {
    return 0;
}