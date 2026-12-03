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

error_code init_vault(char buffer_MPW[MAX_LENGTH_PW]){
    error_code code;

    //Génération du sel
    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof(salt));

    //Dérivation de la clé
    unsigned char key[crypto_secretbox_KEYBYTES];
    code = derivate_key(buffer_MPW, salt, key);
    if (code != OK){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        return code;
    }
    sodium_memzero(buffer_MPW, MAX_LENGTH_PW);

    //Création du coffre
    Vault new_vault;
    code = create_vault(&new_vault);
    if (code != OK){
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return code;
    }
    //Sauvegarde du coffre
    code = save_vault(&new_vault, key, salt);
    if (code != OK){
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        free_vault(&new_vault);
        return code;
    }

    free_vault(&new_vault);
    sodium_memzero(key, crypto_secretbox_KEYBYTES);
    return OK;
}

error_code open_vault(const char *password, unsigned char* key, unsigned char **clear_out, size_t *clear_size_out, unsigned char *salt_out){
    //Ouverture du fichier coffre
    FILE *vault_file = fopen(VAULT_FILE, "rb");
    if (!vault_file){
        return ERR_VAULT_NOT_FOUND;
    }

    //Calcul et vérification de sa longueur
    if (fseek(vault_file, 0, SEEK_END) != 0){
        fclose(vault_file);
        return ERR_READ_FILE;
    }
    long size_vault_file = ftell(vault_file);

    if (size_vault_file == -1){
        fclose(vault_file);
        return ERR_READ_FILE;
    }

    if (size_vault_file < MIN_LENGTH_VAULT){
        fclose(vault_file);
        return ERR_CORR;
    }
    if (fseek(vault_file, 0, SEEK_SET) != 0){
        fclose(vault_file);
        return ERR_READ_FILE;
    }
    
    //Création du buffer
    size_t len = (size_t)size_vault_file;
    unsigned char *data = malloc(len);
    if (data == NULL){
        fclose(vault_file);
        return ERR_NO_MEMORY;
    }

    //Lecture du fichier
    if (fread(data, 1, len, vault_file) != len){
        free(data);
        fclose(vault_file);
        return ERR_READ_FILE;
    }
    fclose(vault_file);

    //Vérification du magic
    if (memcmp(data, VAULT_MAGIC, VAULT_MAGIC_LEN) != 0){
        free(data);
        return ERR_NOT_VAULT;
    }

    //Copie du sel et du nonce dans les paramètres de sortie
    memcpy(salt_out, data + INDEX_START_SALT, crypto_pwhash_SALTBYTES);
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    memcpy(nonce, data + INDEX_START_NONCE, crypto_secretbox_NONCEBYTES);

    //Dérivation clé
    error_code code = derivate_key(password, salt_out, key);
    if (code != OK){
        free(data);
        return code;
    }

    //Calcul de la taille du déchiffré
    size_t size_cipher = len - HEADER_LEN;
    size_t size_clear = size_cipher - crypto_secretbox_MACBYTES;

    //Si déchiffré à une taille de 0, on malloc de 1 pour avoir un pointeur valide quand même
    size_t size_malloc;
    if (size_clear > 0){
        size_malloc = size_clear;
    } else{
        size_malloc = 1;
    }
    unsigned char *clear = malloc(size_malloc);
    if (clear == NULL){
        free(data);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return ERR_NO_MEMORY;
    }

    //Déchiffrement
    code = decrypt(key, data + HEADER_LEN, size_cipher, clear, nonce);
    free(data);
    if (code != OK){
        free(clear);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        return code;
    }

    //On donne le buffer déchiffré et sa taille à l'appelant
    *clear_out = clear;
    *clear_size_out = size_clear;
    return OK;
}

error_code save_vault(const Vault *vault, const unsigned char *key, const unsigned char *salt){
    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size;

    //On transforme le coffre en une suite de données
    code = serialize_vault(vault, &buffer_clear, &size);
    if (code != OK){
        return code;
    }
    unsigned char *buffer_cipher = malloc(size + crypto_secretbox_MACBYTES);
    if (!buffer_cipher){
        sodium_memzero(buffer_clear, size);
        free(buffer_clear);
        return ERR_NO_MEMORY;
    }

    //On chiffre les données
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

    //Ouverture du fichier temporaire
    FILE *tmp = fopen(VAULT_TMP_FILE, "wb");
    if (!tmp){
        free(buffer_cipher);
        return ERR_WRITE_FILE;
    }

    //Écriture des données dans le fichier temporaire
    if (fwrite(VAULT_MAGIC, 1, VAULT_MAGIC_LEN, tmp) != VAULT_MAGIC_LEN || fwrite(salt, 1, crypto_pwhash_SALTBYTES, tmp) != crypto_pwhash_SALTBYTES ||fwrite(nonce, 1, crypto_secretbox_NONCEBYTES, tmp) != crypto_secretbox_NONCEBYTES || fwrite(buffer_cipher, 1, size + crypto_secretbox_MACBYTES, tmp) != size + crypto_secretbox_MACBYTES){
        fclose(tmp);
        remove(VAULT_TMP_FILE);
        free(buffer_cipher);
        return ERR_WRITE_FILE;
    }

    //Le fichier temporaire remplace l'ancien
    fclose(tmp);
    free(buffer_cipher);
    rename(VAULT_TMP_FILE, VAULT_FILE);

    return OK;
}