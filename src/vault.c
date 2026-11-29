#include "GestionnaireMDP.h"

error_code init(char stockageMPW[MAX_LENGTH_PW]){
    //Vérification si un coffre existe déjà
    FILE *f = fopen("MDP.txt", "r");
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
    return OK;
}