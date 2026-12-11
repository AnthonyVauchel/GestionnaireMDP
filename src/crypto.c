#include "GestionnaireMDP.h"

error_code derivate_key(const char *password, const unsigned char *salt, unsigned char *key){
    if (crypto_pwhash(key, crypto_secretbox_KEYBYTES, password, strlen(password), salt, crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) != 0){
        return ERR_NO_MEMORY;
    }
    return OK;
}

error_code encrypt(const unsigned char *key, const unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]){
    randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);
    if (crypto_secretbox_easy(cipher_text, clear, size, nonce, key) != 0){
        return ERR_ENCRYPT;
    }
    return OK;
}

error_code decrypt(const unsigned char *key, const unsigned char *cipher, size_t size, unsigned char *clear_text, const unsigned char nonce[crypto_secretbox_NONCEBYTES]){
    if (size < crypto_secretbox_MACBYTES){
        return ERR_DECRYPT;
    }

    if (crypto_secretbox_open_easy(clear_text, cipher, size, nonce, key) != 0){
        return ERR_DECRYPT;
    }
    return OK;
}

void generate_password(char out_PW[LENGTH_RANDOM_PW]){
    const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.<>?/~";

    for (int i = 0; i < LENGTH_RANDOM_PW; i++){
        out_PW[i] = alphabet[randombytes_uniform(ALPHABET_SIZE)];
    }
    out_PW[LENGTH_RANDOM_PW] = '\0';
}