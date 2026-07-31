#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

void init_crypto(void);
int encrypt_data(const uint8_t *plain, size_t plain_len,
                 uint8_t *cipher, size_t *cipher_len);
int generate_random_key(uint8_t *key, size_t key_len);
int verify_signature(const uint8_t *data, size_t len,
                     const uint8_t *sig, size_t sig_len);

#endif
