#include "GestionnaireMDP.h"

int main(void)
{
    if (sodium_init() < 0) {
        printf("Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    char buffer[256];
    get_master_password(buffer, sizeof(buffer));

    //tests
    /*
    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));
    unsigned char key1[crypto_secretbox_KEYBYTES];
    unsigned char key2[crypto_secretbox_KEYBYTES];
    unsigned char key3[crypto_secretbox_KEYBYTES];
    derivate_key(buffer, salt, key1);
    derivate_key(buffer, salt, key2);
    printf("%i\n", sodium_memcmp(key1, key2, crypto_secretbox_KEYBYTES));
    salt[0] ^= 1;
    derivate_key(buffer, salt, key3);
    printf("%i\n", sodium_memcmp(key1, key3, crypto_secretbox_KEYBYTES));
    */
    
    return 0;
}