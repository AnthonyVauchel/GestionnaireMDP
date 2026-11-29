#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <termios.h>
#include <unistd.h>

#define MAX_LENGTH_PW 256
#define MIN_LENGTH_PW 3
#define VAULT_FILE "coffre.gmdp"
#define VAULT_MAGIC "GMDP"
#define VAULT_MAGIC_LEN 4

typedef enum{
    OK = 0,
    ERR_VAULT_EXISTS, //coffre déjà initialisé
    ERR_PW_MISMATCH, //les deux saisies sont différentes
    ERR_PW_TOO_SHORT, //mot de passe trop court
    ERR_TERMINAL, //erreur de configuration du terminal
    ERR_READ_INTERRUPTED, //lecture interrompue
    ERR_PW_EMPTY, //mot de passe vide
    ERR_NO_MEMORY, //mémoire insuffisante
    ERR_ENCRYPT, //chiffrement impossible
    ERR_CIPHER_TOO_SHORT, //chiffré trop court
    ERR_DECRYPT, //mauvais mot de passe ou fichier modifié
    ERR_FILE, //impossible d'ouvrir le fichier
    ERR_WRITE_FILE //impossible d'écrire dans le fichier
} error_code;

error_code get_master_password(char *buffer, size_t size);
const char *error_message(error_code code);

error_code derivate_key(const char *password, const unsigned char *salt, unsigned char *key);
error_code encrypt(unsigned char *key, unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);
error_code decrypt(unsigned char *key, unsigned char *cipher, size_t size, unsigned char *clear_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);

error_code init(char stockageMPW[MAX_LENGTH_PW]);