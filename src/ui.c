#include "GestionnaireMDP.h"

error_code get_master_password(char *buffer, size_t size){
    struct termios old, new;

    //On sauvegarde les réglages
    if (tcgetattr(STDIN_FILENO, &old) != 0){
        return ERR_TERMINAL;
    }
    new = old;
    new.c_lflag &= ~ECHO; //Masquage, seul le bit ECHO vaut 0
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new) != 0){
        return ERR_TERMINAL;
    }

    char *res = fgets(buffer, size, stdin);

    //On restaure les réglages d'origine
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    printf("\n");

    //Si l'utilisateur interrompt la lecture
    if (res == NULL){
        return ERR_READ_INTERRUPTED;
    }

    //Si l'utilisateur n'entre rien
    buffer[strcspn(buffer, "\n")] = '\0';
    if (strlen(res) == 0){
        return ERR_PW_EMPTY;
    }

    return OK;
}

const char *error_message(error_code code){
    switch (code){
        case OK:
            return "Succès\n";
        case ERR_VAULT_EXISTS:
            return "Erreur : le coffre est déjà initialisé\n";
        case ERR_PW_MISMATCH:
            return "Erreur : les deux entrées sont différentes\n";
        case ERR_PW_TOO_SHORT:
            return "Erreur : le mot de passe est trop court\n";
        case ERR_TERMINAL:
            return "Erreur : impossible de configurer le terminal\n";
        case ERR_READ_INTERRUPTED:
            return "Erreur : lecture interrompue\n";
        case ERR_PW_EMPTY:
            return "Erreur : le mot de passe saisi est vide\n";
        case ERR_NO_MEMORY:
            return "Erreur : mémoire insuffisante\n";
        case ERR_ENCRYPT:
            return "Erreur : chiffrement impossible\n";
        case ERR_DECRYPT:
            return "Erreur : déchiffrement impossible (mauvais mot de passe/fichier corrompu)\n";
        case ERR_WRITE_FILE:
            return "Erreur : impossible d'écrire dans le fichier\n";
        case ERR_VAULT_NOT_FOUND:
            return "Erreur : le coffre n'est pas initialisé\n";
        case ERR_NOT_VAULT:
            return "Erreur : le fichier n'est pas un coffre\n";
        case ERR_READ_FILE:
            return "Erreur : impossible de lire le fichier\n";
    }
    return "Erreur inconnue\n";
}