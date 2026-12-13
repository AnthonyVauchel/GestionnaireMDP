#include "GestionnaireMDP.h"

int main(int argc, char *argv[]){
    error_code code;

    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    code = init_vault_paths();
    if (code != OK){
        fprintf(stderr, "%s\n", error_message(code));
        return 1;
    }

    if (argc != 2){
        fprintf(stderr, "Utilisation : ./gestionnaireMDP <action>\n");
        return 1;
    }

    int returnValue = 0;
    Vault vault = {0};
    Entry toAdd;
    size_t index;
    char buffer_MPW[MAX_LENGTH_PW];
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];

    //-----INITIALISATION-----
    if (strcmp(argv[1], "init") == 0){

        //Vérification de l'existence du coffre
        code = exists_vault();
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Création du mdp
        code = ask_master_password(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
        
        //Initialisation du coffre
        code = init_vault(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
    
    //-----OUVERTURE-----
    } else if (strcmp(argv[1], "open") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
        //Écriture des entrées
        print_entries(&vault);

    //-----AJOUT-----
    } else if (strcmp(argv[1], "add") == 0) {

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Demande les données à mettre dans la nouvelle entrée
        code = ask_entry(&toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Ajoute la nouvelle entrée dans le coffre 
        code = add_entry_vault(&vault, &toAdd);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
        sodium_memzero(&toAdd, sizeof(Entry));

        //Sauvegarde
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        printf("Entrée ajoutée\n");

    //-----RÉCUPÉRATION DES MDP-----
    } else if (strcmp(argv[1], "get") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Message si coffre vide
        if (vault.entry_count == 0){
            printf("Coffre vide\n");
            goto cleanup;
        }

        print_entries(&vault);

        //Récupération de l'index de l'entrée voulue
        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Affichage de l'entrée + mdp
        print_entry_password(&vault, index);

    //-----SUPPRESSION-----
    } else if (strcmp(argv[1], "delete") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Message si coffre vide
        if (vault.entry_count == 0){
            printf("Coffre vide\n");
            goto cleanup;
        }

        print_entries(&vault);

        //Récupération de l'index de l'entrée voulue
        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Suppression de l'entrée
        code = remove_entry(&vault, index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Sauvegarde
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        printf("Entrée supprimée\n");

    //-----MODIFICATION MASTER MDP-----
    } else if (strcmp(argv[1], "passwd") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Demande du nouveau mdp
        code = ask_master_password(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Création d'un nouveau sel et dérivation de la nouvelle clé
        randombytes_buf(salt, sizeof(salt));
        code = derivate_key(buffer_MPW, salt, key);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);

        //Sauvegarde du nouveau mdp
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        printf("Mot de passe maître modifié\n");

    //-----MODIFICATION ENTRÉE-----
    } else if (strcmp(argv[1], "edit") == 0){

        //Déverrouillage du coffre 
        code = unlock_vault(buffer_MPW, &vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Message si coffre vide
        if (vault.entry_count == 0){
            printf("Coffre vide\n");
            goto cleanup;
        }

        print_entries(&vault);

        //Récupération de l'index de l'entrée voulue
        code = ask_entry_number(vault.entry_count, &index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Modification de l'entrée
        code = edit_entry(&vault, index);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }

        //Sauvegarde du coffre
        code = save_vault(&vault, key, salt);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            returnValue = 1;
            goto cleanup;
        }
        
        printf("Entrée modifiée\n");

    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n add\n get\n delete\n passwd\n edit\n");
        returnValue = 1;
    }

    cleanup:
        free_vault(&vault);
        sodium_memzero(key, sizeof(key));
        sodium_memzero(buffer_MPW, sizeof(buffer_MPW));
        sodium_memzero(&toAdd, sizeof(Entry));
        return returnValue;
}
