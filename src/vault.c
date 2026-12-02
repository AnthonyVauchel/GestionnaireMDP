#include "GestionnaireMDP.h"

error_code exists_vault(){
    //Vérification si un coffre existe déjà
    FILE *f = fopen(VAULT_FILE, "r");
    if (f != NULL){
        fclose(f);
        return ERR_VAULT_EXISTS;
    }
    return OK;
}

error_code init_vault(char stockageMPW[MAX_LENGTH_PW]){
    error_code code;

    //Génération du sel
    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));

    //Dérivation de la clé
    unsigned char key[crypto_secretbox_KEYBYTES];
    code = derivate_key(stockageMPW, salt, key);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        return code;
    }
    sodium_memzero(stockageMPW, MAX_LENGTH_PW);

    //Chiffrement du coffre vide
    unsigned char cipher_buffer[crypto_secretbox_MACBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned char empty[1];
    code = encrypt(key, empty, 0, cipher_buffer, nonce);
    if (code != OK){
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return code;
    }

    //Écriture des données à retenir dans le coffre
    FILE *vault = fopen(VAULT_FILE, "wb");
    if (!vault){
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return ERR_WRITE_FILE;
    }

    if (fwrite(VAULT_MAGIC, 1, VAULT_MAGIC_LEN, vault) != VAULT_MAGIC_LEN || fwrite(salt, 1, sizeof(salt), vault ) != sizeof(salt) || fwrite(nonce, 1, sizeof(nonce), vault) != sizeof(nonce) || fwrite(cipher_buffer, 1, sizeof(cipher_buffer), vault) != sizeof(cipher_buffer)){
        fclose(vault);
        remove(VAULT_FILE);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return ERR_WRITE_FILE;
    }

    if (fclose(vault) != 0){
        remove(VAULT_FILE);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return ERR_WRITE_FILE;
    }

    sodium_memzero(key, crypto_secretbox_KEYBYTES);
    return OK;
}

error_code open_vault(const char *password, unsigned char* key, unsigned char **clear_buffer, size_t *clear_buffer_len, unsigned char *salt_out){
    //Ouverture du fichier coffre
    FILE *vault = fopen(VAULT_FILE, "rb");
    if (!vault){
        return ERR_VAULT_NOT_FOUND;
    }

    //Calcul et vérification de sa longueur
    if (fseek(vault, 0, SEEK_END) != 0){
        fclose(vault);
        return ERR_READ_FILE;
    }
    long size = ftell(vault);

    if (size < MIN_LENGTH_VAULT){
        fclose(vault);
        return ERR_DECRYPT;
    }
    if (fseek(vault, 0, SEEK_SET) != 0){
        fclose(vault);
        return ERR_READ_FILE;
    }
    
    //Création du buffer
    size_t len = (size_t)size;
    unsigned char *data = malloc(len);
    if (data == NULL){
        fclose(vault);
        return ERR_NO_MEMORY;
    }

    //Lecture du fichier
    if (fread(data, 1, len, vault) != len){
        free(data);
        fclose(vault);
        return ERR_READ_FILE;
    }

    //Vérification du magic
    if (memcmp(data, VAULT_MAGIC, VAULT_MAGIC_LEN) != 0){
        free(data);
        fclose(vault);
        return ERR_NOT_VAULT;
    }

    memcpy(salt_out, data + INDEX_START_SALT, crypto_pwhash_SALTBYTES);
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    memcpy(nonce, data + INDEX_START_NONCE, crypto_secretbox_NONCEBYTES);

    error_code code = derivate_key(password, salt_out, key);
    if (code != OK){
        free(data);
        fclose(vault);
        return code;
    }

    size_t cipher_len = len - HEADER_LEN;
    size_t clear_len = cipher_len - crypto_secretbox_MACBYTES;
    size_t size_malloc;
    if (clear_len > 0){
        size_malloc = clear_len;
    } else{
        size_malloc = 1;
    }
    unsigned char *clear = malloc(size_malloc);
    if (clear == NULL){
        free(data);
        fclose(vault);
        sodium_memzero(key, sizeof(key));
        return ERR_NO_MEMORY;
    }

    code = decrypt(key, data + HEADER_LEN, len - HEADER_LEN, clear, nonce);
    if (code != OK){
        free(data);
        free(clear);
        fclose(vault);
        sodium_memzero(key, sizeof(key));
        return code;
    }

    *clear_buffer = clear;
    *clear_buffer_len = clear_len;
    free(data);
    fclose(vault);
    return OK;
}

error_code vault_save(const Vault *vault, unsigned char *key, unsigned char *salt){
    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size;

    code = vault_serialize(vault, &buffer_clear, &size);
    if (code != OK){
        return code;
    }
    unsigned char *buffer_cipher = malloc(size + crypto_secretbox_MACBYTES);
    if (!buffer_cipher){
        sodium_memzero(buffer_clear, size);
        free(buffer_clear);
        return ERR_NO_MEMORY;
    }
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    code = encrypt(key, buffer_clear, size, buffer_cipher, nonce);
    if (code != OK){
        sodium_memzero(buffer_clear, size);
        free(buffer_clear);
        free(buffer_cipher);
        return code;
    }
    sodium_memzero(buffer_clear, size);
    free(buffer_clear);

    FILE *tmp = fopen(VAULT_TMP_FILE, "wb");
    if (!tmp){
        free(buffer_cipher);
        return ERR_WRITE_FILE;
    }

    if (fwrite(VAULT_MAGIC, 1, VAULT_MAGIC_LEN, tmp) != VAULT_MAGIC_LEN || fwrite(salt, 1, crypto_pwhash_SALTBYTES, tmp) != crypto_pwhash_SALTBYTES ||fwrite(nonce, 1, crypto_secretbox_NONCEBYTES, tmp) != crypto_secretbox_NONCEBYTES || fwrite(buffer_cipher, 1, size + crypto_secretbox_MACBYTES, tmp) != size + crypto_secretbox_MACBYTES){
        fclose(tmp);
        remove(VAULT_TMP_FILE);
        free(buffer_cipher);
        return ERR_WRITE_FILE;
    }

    fclose(tmp);
    free(buffer_cipher);
    rename(VAULT_TMP_FILE, VAULT_FILE);

    return OK;
}