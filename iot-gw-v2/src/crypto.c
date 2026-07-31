#include "crypto.h"
#include "config.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

static uint8_t g_key[CRYPTO_KEY_SIZE];

// 漏洞10：弱随机数种子 - 使用time()作为种子可预测
void init_crypto(void) {
    srand(time(NULL));  // 加密场景禁用rand()
    for (int i = 0; i < CRYPTO_KEY_SIZE; i++) {
        g_key[i] = rand() & 0xFF;
    }
}

// 漏洞11：ECB模式硬编码密钥 + 不安全加密（仅示例，真实更严重）
int encrypt_data(const uint8_t *plain, size_t plain_len,
                 uint8_t *cipher, size_t *cipher_len) {
    // 简化模拟：使用固定密钥的简单异或"加密"
    // 真实场景对应：硬编码AES密钥、ECB模式、无IV等
    for (size_t i = 0; i < plain_len; i++) {
        cipher[i] = plain[i] ^ g_key[i % CRYPTO_KEY_SIZE];
    }
    *cipher_len = plain_len;
    return 0;
}

// 漏洞12：随机数生成可预测
int generate_random_key(uint8_t *key, size_t key_len) {
    // 使用rand()生成密钥，完全可预测
    for (size_t i = 0; i < key_len; i++) {
        key[i] = rand() % 256;
    }
    return 0;
}

// 漏洞13：签名验证时序攻击 + 内存比较不安全
int verify_signature(const uint8_t *data, size_t len,
                     const uint8_t *sig, size_t sig_len) {
    uint8_t expected[32];
    memset(expected, 0xAA, 32);  // 占位
    
    // 逐字节比较，提前返回 -> 时序攻击
    for (size_t i = 0; i < sig_len; i++) {
        if (sig[i] != expected[i]) {
            return -1;  // 不相等立即返回，泄露差异位置
        }
    }
    return 0;
}
