#include "crypto.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <unistd.h>
#include <fcntl.h>
#endif

// Simple hash function for key derivation
static uint32_t simple_hash(const uint8_t *data, size_t len) {
    uint32_t hash = 5381;
    for (size_t i = 0; i < len; i++) {
        hash = ((hash << 5) + hash) + data[i];
    }
    return hash;
}

void derive_key(const char *password, const uint8_t *salt, uint8_t *key) {
    size_t pwd_len = strlen(password);
    uint8_t *combined = (uint8_t *)malloc(pwd_len + SALT_SIZE);
    
    // Combine password and salt
    memcpy(combined, password, pwd_len);
    memcpy(combined + pwd_len, salt, SALT_SIZE);
    
    // Generate key using multiple rounds of hashing
    for (int i = 0; i < KEY_SIZE; i++) {
        uint32_t hash = simple_hash(combined, pwd_len + SALT_SIZE);
        hash = simple_hash((uint8_t *)&hash, sizeof(hash));
        hash ^= (i * 0x9e3779b9); // Mix in position
        key[i] = (uint8_t)(hash ^ (hash >> 8) ^ (hash >> 16) ^ (hash >> 24));
    }
    
    free(combined);
}

void xor_crypt(const uint8_t *data, size_t data_len, const uint8_t *key, size_t key_len, uint8_t *output) {
    for (size_t i = 0; i < data_len; i++) {
        output[i] = data[i] ^ key[i % key_len];
    }
}

void generate_salt(uint8_t *salt) {
#ifdef _WIN32
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(hProv, SALT_SIZE, salt);
        CryptReleaseContext(hProv, 0);
    } else {
        // Fallback to time-based
        srand((unsigned int)time(NULL));
        for (int i = 0; i < SALT_SIZE; i++) {
            salt[i] = (uint8_t)rand();
        }
    }
#else
    // Use /dev/urandom on Unix systems
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        read(fd, salt, SALT_SIZE);
        close(fd);
    } else {
        // Fallback to time-based
        srand((unsigned int)time(NULL));
        for (int i = 0; i < SALT_SIZE; i++) {
            salt[i] = (uint8_t)rand();
        }
    }
#endif
}

