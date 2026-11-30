#include "GestionnaireMDP.h"

int main(){
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    /*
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
        code = unlock_vault(stockageMPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n");
    }
    */

    //Tests vault_create, vault_free et vault_add_entry
    Vault vault;
    error_code code = vault_create(&vault);
    if (code != OK) {
        fprintf(stderr, "%s", error_message(code));
        return 1;
    }
    printf("Création : %zu entrées capacité %zu\n", vault.entry_count, vault.current_capacity);

    for (int i = 0; i < 20; i++) {
        Entry entry;

        code = vault_add_entry(&vault, &entry);
        sodium_memzero(&entry, sizeof(entry));
        if (code != OK) {
            fprintf(stderr, "Ajout %d : %s", i, error_message(code));
            vault_free(&vault);
            return 1;
        }
    }
    printf("Après ajouts : %zu entrées capacité %zu\n", vault.entry_count, vault.current_capacity);

    vault_free(&vault);
    printf("Après libération : %zu entrées capacité %zu\n", vault.entry_count, vault.current_capacity);


    return 0;
    


}
