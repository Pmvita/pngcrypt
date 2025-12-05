#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "crypto.h"

#define MAGIC "IMGC"
#define VERSION 1
#define MAX_FILENAME_LEN 256

typedef struct {
    char magic[4];
    uint8_t version;
    uint16_t filename_len;
    uint8_t salt[SALT_SIZE];
} imgc_header_t;

// Test encryption function
int test_encrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) return 1;
    
    fseek(input, 0, SEEK_END);
    long file_size = ftell(input);
    fseek(input, 0, SEEK_SET);
    
    if (file_size <= 0) {
        fclose(input);
        return 1;
    }
    
    uint8_t *file_data = (uint8_t *)malloc(file_size);
    if (fread(file_data, 1, file_size, input) != (size_t)file_size) {
        free(file_data);
        fclose(input);
        return 1;
    }
    fclose(input);
    
    const char *filename = strrchr(input_path, '/');
    if (!filename) filename = input_path;
    else filename++;
    
    size_t filename_len = strlen(filename);
    if (filename_len > MAX_FILENAME_LEN) filename_len = MAX_FILENAME_LEN;
    
    uint8_t salt[SALT_SIZE];
    generate_salt(salt);
    
    uint8_t key[KEY_SIZE];
    derive_key(password, salt, key);
    
    uint8_t *encrypted_data = (uint8_t *)malloc(file_size);
    xor_crypt(file_data, file_size, key, KEY_SIZE, encrypted_data);
    
    FILE *output = fopen(output_path, "wb");
    if (!output) {
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    imgc_header_t header;
    memcpy(header.magic, MAGIC, 4);
    header.version = VERSION;
    header.filename_len = (uint16_t)filename_len;
    memcpy(header.salt, salt, SALT_SIZE);
    
    if (fwrite(&header, sizeof(imgc_header_t), 1, output) != 1 ||
        fwrite(filename, 1, filename_len, output) != filename_len ||
        fwrite(encrypted_data, 1, file_size, output) != (size_t)file_size) {
        fclose(output);
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    fclose(output);
    free(file_data);
    free(encrypted_data);
    return 0;
}

// Test decryption function
int test_decrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) return 1;
    
    imgc_header_t header;
    if (fread(&header, sizeof(imgc_header_t), 1, input) != 1) {
        fclose(input);
        return 1;
    }
    
    if (memcmp(header.magic, MAGIC, 4) != 0) {
        fclose(input);
        return 1;
    }
    
    char filename[MAX_FILENAME_LEN + 1];
    if (header.filename_len > MAX_FILENAME_LEN) {
        fclose(input);
        return 1;
    }
    
    if (fread(filename, 1, header.filename_len, input) != header.filename_len) {
        fclose(input);
        return 1;
    }
    filename[header.filename_len] = '\0';
    
    fseek(input, 0, SEEK_END);
    long total_size = ftell(input);
    fseek(input, sizeof(imgc_header_t) + header.filename_len, SEEK_SET);
    long data_size = total_size - ftell(input);
    
    if (data_size <= 0) {
        fclose(input);
        return 1;
    }
    
    uint8_t *encrypted_data = (uint8_t *)malloc(data_size);
    if (fread(encrypted_data, 1, data_size, input) != (size_t)data_size) {
        free(encrypted_data);
        fclose(input);
        return 1;
    }
    fclose(input);
    
    uint8_t key[KEY_SIZE];
    derive_key(password, header.salt, key);
    
    uint8_t *decrypted_data = (uint8_t *)malloc(data_size);
    xor_crypt(encrypted_data, data_size, key, KEY_SIZE, decrypted_data);
    
    FILE *output = fopen(output_path, "wb");
    if (!output) {
        free(encrypted_data);
        free(decrypted_data);
        return 1;
    }
    
    if (fwrite(decrypted_data, 1, data_size, output) != (size_t)data_size) {
        fclose(output);
        free(encrypted_data);
        free(decrypted_data);
        return 1;
    }
    
    fclose(output);
    free(encrypted_data);
    free(decrypted_data);
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 5) {
        printf("Usage: %s <encrypt|decrypt> <input> <output> <password>\n", argv[0]);
        return 1;
    }
    
    const char *command = argv[1];
    const char *input = argv[2];
    const char *output = argv[3];
    const char *password = argv[4];
    
    int result;
    if (strcmp(command, "encrypt") == 0) {
        result = test_encrypt_file(input, output, password);
        if (result == 0) {
            printf("Successfully encrypted '%s' to '%s'\n", input, output);
        } else {
            printf("Error: Encryption failed\n");
        }
    } else if (strcmp(command, "decrypt") == 0) {
        result = test_decrypt_file(input, output, password);
        if (result == 0) {
            printf("Successfully decrypted '%s' to '%s'\n", input, output);
        } else {
            printf("Error: Decryption failed\n");
        }
    } else {
        printf("Error: Unknown command '%s'\n", command);
        return 1;
    }
    
    return result;
}

