#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

#define SALT_SIZE 16
#define KEY_SIZE 32

// Key derivation function - generates key from password and salt
void derive_key(const char *password, const uint8_t *salt, uint8_t *key);

// XOR encryption/decryption (same function for both)
void xor_crypt(const uint8_t *data, size_t data_len, const uint8_t *key, size_t key_len, uint8_t *output);

// Generate random salt
void generate_salt(uint8_t *salt);

#endif // CRYPTO_H

