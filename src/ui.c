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
        return ERR_EMPTY_INPUT;
    }

    return OK;
}

error_code ask_new_password(char stockageMPW[MAX_LENGTH_PW]){
    error_code code;
    char tmp[MAX_LENGTH_PW];

    //Demande du mdp
    printf("Veuillez entrer votre nouveau mot de passe :\n");
    code = get_master_password(stockageMPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        return code;
    }
    strcpy(tmp, stockageMPW);

    //Confirmation du mdp
    printf("Veuillez confirmer votre nouveau mot de passe :\n");
    code = get_master_password(stockageMPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return code;
    }

    //Vérification que les 2 soient identiques
    if (strcmp(tmp, stockageMPW) != 0){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_MISMATCH;
    }

    //Vérification que le mdp contient assez de caractères
    if (strlen(stockageMPW) < MIN_LENGTH_PW){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_TOO_SHORT;
    }

    sodium_memzero(tmp, MAX_LENGTH_PW);
    return OK;
}

error_code unlock_vault(char stockageMPW[MAX_LENGTH_PW], Vault *vault, unsigned char *out_key, unsigned char *out_salt){
    error_code code;
    unsigned char *clear_buffer = NULL;
    size_t size_clear = 0;

    //Saisie du mdp
    printf("Veuillez saisir votre mot de passe principal :\n");
    code = get_master_password(stockageMPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        return code;
    }

    //Ouverture du coffre
    code = open_vault(stockageMPW, out_key, &clear_buffer, &size_clear, out_salt);
    if (code != OK){
        sodium_memzero(stockageMPW, MAX_LENGTH_PW);
        sodium_memzero(out_key, crypto_secretbox_KEYBYTES);
        return code;
    }
    sodium_memzero(stockageMPW, MAX_LENGTH_PW);

    code = vault_deserialize(vault, clear_buffer, size_clear);
    if (code != OK){
        sodium_memzero(clear_buffer, size_clear);
        sodium_memzero(out_key, crypto_secretbox_KEYBYTES);
        free(clear_buffer);
        return code;
    }

    //Effacement des données sensibles
    sodium_memzero(clear_buffer, size_clear);
    free(clear_buffer);
    return OK;
}

void print_entries(Vault *vault){
    if (vault->entry_count == 0){
        printf("\nCoffre vide\n");
    } else {
        for (size_t i = 0; i < vault->entry_count; i++){
            printf("\nSite : %s\nIdentifiant : %s\n", vault->entries[i].site, vault->entries[i].username);
        }
    }
}

error_code ask_entry(Entry *entry){
    error_code code;
    memset(entry, 0, sizeof(Entry));
    char buffer[MAX_LENGTH_ENTRY];

    printf("\nVeuillez entrer le nom du site :\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] == '\0'){
        return ERR_EMPTY_INPUT;
    }
    strcpy(entry->site, buffer);

    printf("\nVeuillez entrer votre identifiant :\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] == '\0'){
        return ERR_EMPTY_INPUT;
    }
    strcpy(entry->username, buffer);

    printf("\nVeuillez entrer votre mot de passe :\n");
    code = get_master_password(buffer, MAX_LENGTH_ENTRY);
    if (code != OK){
        sodium_memzero(buffer, MAX_LENGTH_ENTRY);
        sodium_memzero(entry, sizeof(Entry));
        return code;
    }
    strcpy(entry->password, buffer);

    sodium_memzero(buffer, MAX_LENGTH_ENTRY);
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
        case ERR_EMPTY_INPUT:
            return "Erreur : une input saisie est vide\n";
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
    }
    return "Erreur inconnue\n";
}