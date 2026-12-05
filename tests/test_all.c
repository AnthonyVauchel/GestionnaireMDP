#include "GestionnaireMDP.h"

/*
//Tests dérivation clé
static void test_derivate_key()
{
    printf("Dérivation clé\n");
    char *buffer = "mdp";

    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));
    unsigned char key1[crypto_secretbox_KEYBYTES];
    unsigned char key2[crypto_secretbox_KEYBYTES];
    unsigned char key3[crypto_secretbox_KEYBYTES];
    derivate_key(buffer, salt, key1);
    derivate_key(buffer, salt, key2);
    printf("Comparaison même sel (doit être = 0) %i\n", sodium_memcmp(key1, key2, crypto_secretbox_KEYBYTES));
    salt[0] ^= 1;
    derivate_key(buffer, salt, key3);
    printf("Comparaison sel différent (doit être != 0) %i\n", sodium_memcmp(key1, key3, crypto_secretbox_KEYBYTES));
}

//Tests chiffrement/déchiffrement
static void test_encrypt_decrypt()
{
    printf("Chiffrement/déchiffrement\n");

    unsigned char key[crypto_secretbox_KEYBYTES];
    randombytes_buf(key, sizeof(key));
    char *clear = "motdepasse123";
    size_t len_clear = strlen(clear);
    unsigned char buffer_cipher[len_clear + crypto_secretbox_MACBYTES];
    unsigned char buffer_clear[len_clear];
    unsigned char buffer_nonce[crypto_secretbox_NONCEBYTES];
    encrypt(key, (unsigned char*) clear, len_clear, buffer_cipher, buffer_nonce);
    size_t len_cipher = len_clear + crypto_secretbox_MACBYTES;
    decrypt(key, buffer_cipher, len_cipher, buffer_clear, buffer_nonce);
    printf("Comparaison même mot (doit être = 0) %i\n", memcmp(buffer_clear, clear, len_clear));

    randombytes_buf(key, crypto_secretbox_KEYBYTES);
    unsigned char cipher1[len_cipher];
    unsigned char cipher2[len_cipher];
    unsigned char nonce1[crypto_secretbox_NONCEBYTES];
    unsigned char nonce2[crypto_secretbox_NONCEBYTES];
    encrypt(key, (unsigned char *)clear, len_clear, cipher1, nonce1);
    encrypt(key, (unsigned char *)clear, len_clear, cipher2, nonce2);
    printf("Comparaison chiffréss du même mot (doit être != 0) %x\n", memcmp(cipher1, cipher2, len_cipher));
}

//Tests init_vault/unlock_vault
static void test_vault_file()
{
    Vault vault;
    error_code code;
    printf("Tests construction coffre\n");
    char stockageMPW[MAX_LENGTH_PW];
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];

    code = exists_vault();
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        fprintf(stderr, "%s\n", error_message(code));
    }
    code = ask_master_password(stockageMPW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        fprintf(stderr, "%s\n", error_message(code));
    }
    code = init_vault(stockageMPW);
    if (code != OK){
        fprintf(stderr, "%s\n", error_message(code));
    }
    code = unlock_vault(stockageMPW, &vault, key, salt);
    if (code != OK){
        fprintf(stderr, "%s\n", error_message(code));
    }
}


//Tests create_vault/add_entry_vault/free_vault
static void test_entries()
{
    printf("Entrées en mémoire\n");

    Vault vault;
    create_vault(&vault);
    printf("nb d'entrées à la création = 0 : %d\n", vault.entry_count == 0);
    printf("capacité à la création = 8 : %d\n", vault.current_capacity == BASIC_VAULT_CAPACITY);

    for (int i = 0; i < 20; i++) {
        Entry entry;
        add_entry_vault(&vault, &entry);
    }
    printf("nb d'entrées après 20 ajouts = 20 : %d\n", vault.entry_count == 20);
    printf("capacité après 20 ajouts = 32 : %d\n", vault.current_capacity == 32);

    free_vault(&vault);
    printf("entry_count = %zu current capacity = %zu\n", vault.entry_count, vault.current_capacity);

    free_vault(&vault);
    printf("free une deuxieme fois");

    Entry entry;
    add_entry_vault(&vault, &entry);

    printf("entry_count = %zu current_capacity = %zu\n",vault.entry_count, vault.current_capacity);
    free_vault(&vault);

    unsigned char *buffer;
    size_t size;
    serialize_vault(&vault, &buffer, &size);
    printf("taille (doit etre 8) = %zu\n", size);
    free(buffer);

    for (int i = 0; i < 3; i++) {
        Entry entry;
        memset(&entry, 0, sizeof(entry));
        snprintf(entry.site, sizeof(entry.site), "site%d", i);
        add_entry_vault(&vault, &entry);
    }
    serialize_vault(&vault, &buffer, &size);
    printf("taille (doit etre 1160) = %zu\n", size);
    size_t count;
    memcpy(&count, buffer, sizeof(size_t));
    printf("compteur (doit etre 3) = %zu\n", count);
    printf("premiere entree identique (doit etre 0) = %d\n", memcmp(buffer + sizeof(size_t), &vault.entries[0], sizeof(Entry)));

    free(buffer);

    Vault original;
    create_vault(&original);

    for (int i = 0; i < 3; i++) {
        Entry entry;
        add_entry_vault(&original, &entry);
    }

    unsigned char *buffer_deserialize = NULL;
    size = 0;
    serialize_vault(&original, &buffer_deserialize, &size);

    Vault restored;
    error_code code = deserialize_vault(&restored, buffer_deserialize, size);
    if (code != OK) {
        fprintf(stderr, "%s\n", error_message(code));
        return;
    } else {
        int same = (restored.entry_count == original.entry_count);
        for (size_t i = 0; i < original.entry_count; i++) {
            if (memcmp(&restored.entries[i], &original.entries[i], sizeof(Entry)) != 0){
                same = 0;
            }      
        }
        printf("aller retour fonctionne (doit etre 1): %d, nb d'entrées dans le restauré : %zu\n", same, restored.entry_count);
        free_vault(&restored);
    }

    Vault broken;
    code = deserialize_vault(&broken, buffer_deserialize, size - 1);
    printf("buffer tronqué refusé (doit etre != OK) %i\n", code);
    if (code == OK){
        free_vault(&broken);
    }
        
    sodium_memzero(buffer_deserialize, size);
    free(buffer_deserialize);
    free_vault(&original);
}

static void test_save()
{
    // Tests save_vault
    error_code code;
    remove(VAULT_FILE);
    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));
    unsigned char key[crypto_secretbox_KEYBYTES];
    derivate_key("mdp", salt, key);

    Vault to_save;
    create_vault(&to_save);
    for (int i = 0; i < 2; i++) {
        Entry entry;
        memset(&entry, 0, sizeof(entry));
        snprintf(entry.site, sizeof(entry.site), "site%d", i);
        add_entry_vault(&to_save, &entry);
    }

    code = save_vault(&to_save, key, salt);
    printf("save (doit etre 0) = %d\n", code);

    FILE *f = fopen(VAULT_TMP_FILE, "r");
    printf("fichier tmp supprime (doit etre 1) = %d\n", f == NULL);
    if (f) fclose(f);

    unsigned char key2[crypto_secretbox_KEYBYTES];
    unsigned char salt2[crypto_pwhash_SALTBYTES];
    unsigned char *clear = NULL;
    size_t clear_len = 0;
    code = open_vault("mdp", key2, &clear, &clear_len, salt2);
    printf("reouverture (doit etre 0) = %d\n", code);

    Vault reloaded;
    deserialize_vault(&reloaded, clear, clear_len);
    printf("nb entrees apres reouverture (doit etre 2) = %zu\n", reloaded.entry_count);
    printf("premiere entree identique (doit etre 0) = %d\n",
            memcmp(&reloaded.entries[0], &to_save.entries[0], sizeof(Entry)));

    free(clear);
    free_vault(&reloaded);
    free_vault(&to_save);
    remove(VAULT_FILE);
}
    */


int main(void)
{
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }
    /*
    test_encrypt_decrypt();
    test_save();
    test_derivate_key();
    test_entries();
    test_vault_file();
    */
    return 0;
}