#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <termios.h>
#include <unistd.h>

#define MAX_LENGTH_ENTRY 128
#define MAX_LENGTH_PW 256
#define LENGTH_RANDOM_PW 10
#define MIN_LENGTH_PW 3
#define VAULT_FILE "coffre.gmdp"
#define VAULT_DIR ".gmpd"
#define VAULT_MAGIC "GMDP"
#define VAULT_MAGIC_LEN 4
#define MIN_LENGTH_VAULT 60 //4 + 16 + 24 + 16 = magic + sel + nonce + tag
#define INDEX_START_SALT 4
#define INDEX_START_NONCE 20
#define HEADER_LEN 44 //magic + sel + nonce
#define BASIC_VAULT_CAPACITY 8
#define MAX_NUMBER_ENTRY_CAPACITY 8
#define ALPHABET_SIZE (sizeof(alphabet) - 1)

typedef struct{
    char site[MAX_LENGTH_ENTRY];
    char username[MAX_LENGTH_ENTRY];
    char password[MAX_LENGTH_PW];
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
    ERR_CORR, //contenu corrompu
    ERR_INVALID_CHOICE, //choix invalide
    ERR_PATH //impossible de créer un dossier
} error_code;


//ui.c
error_code get_password(char *buffer_PW, size_t size_PW);
error_code ask_master_password(char buffer_MPW[MAX_LENGTH_PW]);
error_code unlock_vault(char buffer_MPW[MAX_LENGTH_PW], Vault *vault_to_unlock, unsigned char *out_key, unsigned char *out_salt);
void print_entries(const Vault *vault);
error_code ask_entry(Entry *entry);
error_code ask_entry_number(size_t max_entries, size_t *out_index);
void print_entry_password(Vault *vault, size_t index);
error_code edit_entry(Vault *vault, size_t index);
const char *error_message(error_code code);

//crypto.c
error_code derivate_key(const char *password, const unsigned char *salt, unsigned char *key);
error_code encrypt(const unsigned char *key, const unsigned char *clear, size_t size, unsigned char *cipher_text, unsigned char nonce[crypto_secretbox_NONCEBYTES]);
error_code decrypt(const unsigned char *key, const unsigned char *cipher, size_t size, unsigned char *clear_text, const unsigned char nonce[crypto_secretbox_NONCEBYTES]);
void generate_password(char out_PW[LENGTH_RANDOM_PW]);

//vault.c
error_code exists_vault();
error_code init_vault(char buffer_MPW[MAX_LENGTH_PW]);
error_code open_vault(const char *password, unsigned char* key, unsigned char **clear_buffer, size_t *clear_buffer_len, unsigned char *salt_out);
error_code save_vault(const Vault *vault, const unsigned char *key, const unsigned char *salt);
error_code init_vault_paths();

//entry.c
error_code create_vault(Vault *vault);
void free_vault(Vault *vault);
error_code add_entry_vault(Vault *vault, const Entry *entry);
error_code serialize_vault(const Vault *vault, unsigned char **out_buffer, size_t *out_size);
error_code deserialize_vault(Vault *vault, const unsigned char *buffer, size_t len_buffer);
error_code remove_entry(Vault *vault, size_t index);