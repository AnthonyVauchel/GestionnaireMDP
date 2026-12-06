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
    Vault vault;
    size_t index;
    char buffer_MPW[MAX_LENGTH_PW];
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];

    //-----INITIALISATION-----
    if (strcmp(argv[1], "init") == 0){

        //Vérification de l'existence du coffre
        code = exists_vault();
        if (code != OK){
            sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }

        //Création du mdp
        code = ask_master_password(buffer_MPW);
        if (code != OK){
            sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        
        //Initialisation du coffre
        code = init_vault(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
    
    //-----OUVERTURE-----
    } else if (strcmp(argv[1], "open") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        //Écriture des entrées
        print_entries(&vault);

        free_vault(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);

    //-----AJOUT-----
    } else if (strcmp(argv[1], "add") == 0) {

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        //Demande les données à mettre dans la nouvelle entrée
        Entry toAdd;
        code = ask_entry(&toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            sodium_memzero(&toAdd, sizeof(Entry));
            return 1;
        }

        //Ajoute la nouvelle entrée dans le coffre 
        code = add_entry_vault(&vault, &toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            sodium_memzero(&toAdd, sizeof(Entry));
            return 1;
        }
        sodium_memzero(&toAdd, sizeof(Entry));

        //Sauvegarde
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        free_vault(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);

    //-----RÉCUPÉRACTION DES MDP-----
    } else if (strcmp(argv[1], "get") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        print_entries(&vault);

        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }
        print_entry_password(&vault, index);

        free_vault(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);

    //-----SUPPRESSION-----
    } else if (strcmp(argv[1], "delete") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        print_entries(&vault);

        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        code = remove_entry(&vault, index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }

        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        printf("Entrée supprimée\n");

        free_vault(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);

    //-----MODIFICATION MASTER MDP-----
    } else if (strcmp(argv[1], "psswd") == 0){

        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        code = ask_master_password(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        randombytes_buf(salt, sizeof(salt));
        code = derivate_key(buffer_MPW, salt, key);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
            return 1;
        }
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);

        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        printf("Mot de passe maître modifié\n");
        free_vault(&vault);
        sodium_memzero(key, crypto_secretbox_KEYBYTES);

    //-----MODIFICATION ENTRÉE-----
    } else if (strcmp(argv[1], "edit") == 0){

        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        print_entries(&vault);

        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }

        code = edit_entry(&vault, index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            free_vault(&vault);
            sodium_memzero(key, crypto_secretbox_KEYBYTES);
            return 1;
        }
        printf("Entrée modifiée\n");

        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        free_vault(&vault);
        
    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n get\n delete\n psswd\n edit\n");
        return 1;
    }

    return 0;
}
