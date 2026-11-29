#include "GestionnaireMDP.h"

error_code init(char stockageMPW[MAX_LENGTH_PW]){
    //Vérification si un coffre existe déjà
    FILE *f = fopen(VAULT_FILE, "r");
    if (f != NULL){
        fclose(f);
        return ERR_VAULT_EXISTS;
    }

    char tmp[MAX_LENGTH_PW];

    error_code code;
    printf("Veuillez entrer votre nouveau mot de passe :\n");
    code = get_master_password(stockageMPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        return code;
    }
    strcpy(tmp, stockageMPW);

    printf("Veuillez confirmer votre nouveau mot de passe :\n");
    code = get_master_password(stockageMPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return code;
    }

    if (strcmp(tmp, stockageMPW) != 0){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_MISMATCH;
    }
    if (strlen(stockageMPW) < MIN_LENGTH_PW){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_TOO_SHORT;
    }

    sodium_memzero(tmp, MAX_LENGTH_PW);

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
        return ERR_FILE;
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
        return ERR_FILE;
    }

    sodium_memzero(key, crypto_secretbox_KEYBYTES);
    return OK;
}