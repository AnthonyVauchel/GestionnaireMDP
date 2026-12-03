#include "GestionnaireMDP.h"

int main(int argc, char *argv[]){
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    if (argc != 2){
        fprintf(stderr, "Utilisation : ./gestionnaireMDP <action>\n");
        return 1;
    }
    error_code code;

    if (strcmp(argv[1], "init") == 0){
        char stockageMPW[MAX_LENGTH_PW];

        //Vérification de l'existance du coffre
        code = exists_vault();
        if (code != OK){
            sodium_memzero(stockageMPW, MAX_LENGTH_PW);
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }

        //Création du mdp
        code = ask_new_password(stockageMPW);
        if (code != OK){
            sodium_memzero(stockageMPW, MAX_LENGTH_PW);
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        
        //Initialisation du coffre
        code = init_vault(stockageMPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
    } else if (strcmp(argv[1], "open") == 0){
        char stockageMPW[MAX_LENGTH_PW];
        Vault vault;
        unsigned char key[crypto_secretbox_KEYBYTES];
        unsigned char salt[crypto_pwhash_SALTBYTES];
        code = unlock_vault(stockageMPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        print_entries(&vault);
        vault_free(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
    } else if (strcmp(argv[1], "add") == 0) {
        char stockageMPW[MAX_LENGTH_PW];
        Vault vault;
        unsigned char key[crypto_secretbox_KEYBYTES];
        unsigned char salt[crypto_pwhash_SALTBYTES];
        code = unlock_vault(stockageMPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }
        Entry toAdd;
        code = ask_entry(&toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            vault_free(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            sodium_memzero(&toAdd, sizeof(Entry));
            return 1;
        }
        code = vault_add_entry(&vault, &toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            vault_free(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            sodium_memzero(&toAdd, sizeof(Entry));
            return 1;
        }
        sodium_memzero(&toAdd, sizeof(Entry));
        code = vault_save(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            vault_free(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }
        vault_free(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n");
    }

    return 0;
}
