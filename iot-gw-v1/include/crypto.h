#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint8_t key[16];
    uint8_t iv[16];
    int initialized;
} aes_context_t;

typedef struct {
    uint8_t hash[32];
    uint64_t length;
} sha256_context_t;

int crypto_init(void);
int aes_encrypt(aes_context_t *ctx, const uint8_t *input, uint8_t *output, size_t len);
int aes_decrypt(aes_context_t *ctx, const uint8_t *input, uint8_t *output, size_t len);
int sha256_hash(const uint8_t *data, size_t len, uint8_t *output);
int generate_random(uint8_t *buf, size_t len);
int hmac_sha256(const uint8_t *key, size_t key_len,
                const uint8_t *data, size_t data_len,
                uint8_t *output);
int verify_firmware_signature(const uint8_t *fw_data, size_t fw_len,
                              const uint8_t *signature, size_t sig_len);

#endif /* CRYPTO_H */