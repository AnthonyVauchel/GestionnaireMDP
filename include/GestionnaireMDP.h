#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <termios.h>
#include <unistd.h>

#define MAX_LENGTH_ENTRY 128
#define MAX_LENGTH_PW 256
#define MIN_LENGTH_PW 3
#define VAULT_FILE "coffre.gmdp"
#define VAULT_TMP_FILE VAULT_FILE ".tmp"
#define VAULT_MAGIC "GMDP"
#define VAULT_MAGIC_LEN 4
#define MIN_LENGTH_VAULT 60 //4 + 16 + 24 + 16 = magic + sel + nonce + tag
#define INDEX_START_SALT 4
#define INDEX_START_NONCE 20
#define HEADER_LEN 44 //magic + sel + nonce
#define BASIC_VAULT_CAPACITY 8

typedef struct{
    char site[MAX_LENGTH_ENTRY];
    char username[MAX_LENGTH_ENTRY];
    char password[MAX_LENGTH_ENTRY];
} Entry;

typedef struct{
    Entry *entries;
    size_t entry_count;
    size_t current_capacity;
} Vault;

typedef enum{
    OK = 0,
    ERR_VAULT_EXISTS, //coffre déjà initialisé
    ERR_PW_MISMATCH, //les deux saisies sont différentes
    ERR_PW_TOO_SHORT, //mot de passe trop court
    ERR_TERMINAL, //erreur de configuration du terminal
    ERR_READ_INTERRUPTED, //lecture interrompue
    ERR_EMPTY_INPUT, //input vide
    ERR_NO_MEMORY, //mémoire insuffisante
    ERR_ENCRYPT, //chiffrement impossible
    ERR_DECRYPT, //mauvais mot de passe ou fichier modifié
    ERR_WRITE_FILE, //impossible d'écrire dans le fichier
    ERR_VAULT_NOT_FOUND, //le fichier coffre n'existe pas
    ERR_NOT_VAULT, //le fichier n'est pas un coffre
    ERR_READ_FILE, //impossible de lire dans le fichier
    ERR_CORR //contenu corrompu
} error_code;

error_code get_master_password(char *buffer, size_t size);
error_code ask_new_password(char stockageMPW[MAX_LENGTH_PW]);
error_code unlock_vault(char stockageMPW[MAX_LENGTH_PW], Vault *vault, unsigned char *out_key, unsigned char *out_salt);
void print_entries(Vault *vault);
error_code ask_entry(Entry *entry);
const char *error_message(error_code code);

error_code derivate_key(const char *password, const unsigned char *salt, unsigned char *key);
error_code encrypt(unsigned char *key, unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);
error_code decrypt(unsigned char *key, unsigned char *cipher, size_t size, unsigned char *clear_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);

error_code exists_vault();
error_code init_vault(char stockageMPW[MAX_LENGTH_PW]);
error_code open_vault(const char *password, unsigned char* key, unsigned char **clear_buffer, size_t *clear_buffer_len, unsigned char *salt_out);
error_code vault_save(const Vault *vault, unsigned char *key, unsigned char *salt);

error_code vault_create();
void vault_free(Vault *vault);
error_code vault_add_entry(Vault *vault, const Entry *entry);
error_code vault_serialize(const Vault *vault, unsigned char **out_buffer, size_t *out_len);
error_code vault_deserialize(Vault *vault, const unsigned char *buffer, size_t len_buffer);