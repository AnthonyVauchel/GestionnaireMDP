#include "GestionnaireMDP.h"

int derivate_key(const char *password, const unsigned char *salt, unsigned char *key){
    if (crypto_pwhash(key, crypto_secretbox_KEYBYTES, password, strlen(password), salt, crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13) != 0){
        printf("Erreur : manque de mémoire\n");
        return 1;
    }
    return 0;
}

int encrypt(unsigned char *key, unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]){
    randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);
    if (crypto_secretbox_easy(cipher_text, clear, size, nonce, key) != 0){
        printf("Erreur : chiffrement impossible\n");
        return 1;
    }
    return 0;
}

int decrypt(unsigned char *key, unsigned char *cipher, size_t size, unsigned char *clear_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]){
    if (size < crypto_secretbox_MACBYTES){
        printf("Erreur : taille du chiffré trop petit\n");
        return 1;
    }

    if (crypto_secretbox_open_easy(clear_text, cipher, size, nonce, key) != 0){
        printf("Erreur : déchiffrement impossible\n");
        return 1;
    }
    return 0;
}