#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <termios.h>
#include <unistd.h>

#define MAX_LENGTH_PW 256

int get_master_password(char *buffer, size_t size);

int derivate_key(const char *password, const unsigned char *salt, unsigned char *key);
int encrypt(unsigned char *key, unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);
int decrypt(unsigned char *key, unsigned char *cipher, size_t size, unsigned char *clear_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);

int init(char stockageMPW[MAX_LENGTH_PW]);