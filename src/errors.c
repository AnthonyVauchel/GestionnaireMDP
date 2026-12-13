#include "GestionnaireMDP.h"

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
        case ERR_EMPTY_INPUT:
            return "Erreur : une saisie est vide\n";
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
        case ERR_CORR:
            return "Erreur : contenu corrompu\n";
        case ERR_INVALID_CHOICE:
            return "Erreur : choix invalide";
        case ERR_PATH:
            return "Erreur : impossible de créer le dossier du coffre";
    }
    return "Erreur inconnue\n";
}