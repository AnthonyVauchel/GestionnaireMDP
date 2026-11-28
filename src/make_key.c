#include "GestionnaireMDP.h"

int get_master_key(char *buffer, size_t size){
    struct termios old, new;
    printf("Veuillez saisir votre mot de passe :\n");

    //On sauvegarde les réglages
    if (tcgetattr(STDIN_FILENO, &old) != 0){
        printf("Erreur : impossible de sauvegarder les réglages du terminal");
        return -1;
    }
    new = old;
    new.c_lflag &= ~ECHO; //Masquage, seul le bit ECHO vaut 0
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new) != 0){
        return -1;
    }

    char *res = fgets(buffer, size, stdin);

    //On applique les réglages de new
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    printf("\n");

    //Si l'utilisateur interrompt la lecture
    if (res == NULL){
        printf("Erreur : lecture interrompue");
        return -1;
    }

    //Si l'utilisateur n'entre rien
    buffer[strcspn(buffer, "\n")] = '\0';
    if (strlen(res) == 0){
        printf("Erreur : le mot de passe saisie est vide");
        return -1;
    }

    return 0;
}