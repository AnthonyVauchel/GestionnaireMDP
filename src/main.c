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
        printf(" nb entrées : %zu\n", vault.entry_count);
        vault_free(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n");
    }

    return 0;
    


}
