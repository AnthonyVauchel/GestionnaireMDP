#include "GestionnaireMDP.h"

int main(void)
{
    if (sodium_init() < 0) {
        printf("Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    //tests encrypt et decrypt
    /*
    
    char *clear = "motdepasse123";
    size_t len_clear = strlen(clear);
    unsigned char buffer_cipher[len_clear + crypto_secretbox_MACBYTES];
    unsigned char buffer_clear[len_clear];
    unsigned char buffer_nonce[crypto_secretbox_NONCEBYTES];
    encrypt(key, (unsigned char*) clear, len_clear, buffer_cipher, buffer_nonce);
    size_t len_cipher = len_clear + crypto_secretbox_MACBYTES;
    decrypt(key, buffer_cipher, len_cipher, buffer_clear, buffer_nonce);
    printf("%i\n", memcmp(buffer_clear, clear, len_clear));
    */

    /*
    unsigned char key[crypto_secretbox_KEYBYTES];
    randombytes_buf(key, crypto_secretbox_KEYBYTES);

    char *clear = "motdepasse123";
    size_t len_clear = strlen(clear);
    size_t len_cipher = len_clear + crypto_secretbox_MACBYTES;

    unsigned char cipher1[len_cipher];
    unsigned char cipher2[len_cipher];
    unsigned char nonce1[crypto_secretbox_NONCEBYTES];
    unsigned char nonce2[crypto_secretbox_NONCEBYTES];

    encrypt(key, (unsigned char *)clear, len_clear, cipher1, nonce1);
    encrypt(key, (unsigned char *)clear, len_clear, cipher2, nonce2);

    char hex[len_cipher * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), cipher1, len_cipher);
    printf("Chiffré 1 : %s\n", hex);
    sodium_bin2hex(hex, sizeof(hex), cipher2, len_cipher);
    printf("Chiffré 2 : %s\n", hex);
    */
   
    return 0;
}