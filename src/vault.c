#include "GestionnaireMDP.h"

int init(char stockageMPW[MAX_LENGTH_PW]){
    //Vérification si un coffre existe déjà
    FILE *f = fopen("MDP.txt", "r");
    if (f != NULL){
        printf("Erreur : coffre déjà initialisé\n");
        fclose(f);
        return 1;
    }

    char tmp[MAX_LENGTH_PW];

    printf("Veuillez entrer votre nouveau mot de passe :\n");
    if (get_master_password(stockageMPW, MAX_LENGTH_PW) != 0){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        return 1;
    }
    strcpy(tmp, stockageMPW);

    printf("Veuillez confirmer votre nouveau mot de passe :\n");
    if (get_master_password(stockageMPW, MAX_LENGTH_PW) != 0){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return 1;
    }

    if (strcmp(tmp, stockageMPW) != 0){
        printf("Erreur : les deux entrées sont différentes\n");
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return 1;
    }
    if (strlen(stockageMPW) < 12){
        printf("Erreur : le mot de passe doit contenir au moins 12 caractères\n");
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return 1;
    }

    sodium_memzero(tmp, MAX_LENGTH_PW);
    return 0;
}