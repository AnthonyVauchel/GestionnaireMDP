#include "GestionnaireMDP.h"

error_code get_password(char *buffer_PW, size_t size_PW){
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

    char *res = fgets(buffer_PW, size_PW, stdin);

    //On restaure les réglages d'origine
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    printf("\n");

    //Si l'utilisateur interrompt la lecture
    if (res == NULL){
        return ERR_READ_INTERRUPTED;
    }

    //Si l'utilisateur n'entre rien
    buffer_PW[strcspn(buffer_PW, "\n")] = '\0';
    if (strlen(buffer_PW) == 0){
        return ERR_EMPTY_INPUT;
    }

    return OK;
}

error_code ask_master_password(char buffer_MPW[MAX_LENGTH_PW]){
    error_code code;
    char tmp[MAX_LENGTH_PW];

    //Demande du mdp
    printf("Veuillez entrer votre nouveau mot de passe :\n");
    code = get_password(buffer_MPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        return code;
    }
    strcpy(tmp, buffer_MPW);

    //Confirmation du mdp
    printf("Veuillez confirmer votre nouveau mot de passe :\n");
    code = get_password(buffer_MPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return code;
    }

    //Vérification que les 2 sont identiques
    if (strcmp(tmp, buffer_MPW) != 0){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_MISMATCH;
    }

    //Vérification que le mdp contient assez de caractères
    if (strlen(buffer_MPW) < MIN_LENGTH_PW){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        sodium_memzero(tmp, MAX_LENGTH_PW);
        return ERR_PW_TOO_SHORT;
    }

    sodium_memzero(tmp, MAX_LENGTH_PW);
    return OK;
}

error_code unlock_vault(char buffer_MPW[MAX_LENGTH_PW], Vault *vault_to_unlock, unsigned char *out_key, unsigned char *out_salt){
    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size_clear = 0;

    //Saisie du mdp
    printf("Veuillez saisir votre mot de passe principal :\n");
    code = get_password(buffer_MPW, MAX_LENGTH_PW);
    if (code != OK){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        return code;
    }

    //Ouverture du coffre
    code = open_vault(buffer_MPW, out_key, &buffer_clear, &size_clear, out_salt);
    if (code != OK){
        sodium_memzero(buffer_MPW, MAX_LENGTH_PW);
        sodium_memzero(out_key, crypto_secretbox_KEYBYTES);
        return code;
    }
    sodium_memzero(buffer_MPW, MAX_LENGTH_PW);

    //Transformation en objet Vault
    code = deserialize_vault(vault_to_unlock, buffer_clear, size_clear);
    if (code != OK){
        sodium_memzero(buffer_clear, size_clear);
        sodium_memzero(out_key, crypto_secretbox_KEYBYTES);
        free(buffer_clear);
        return code;
    }

    //Effacement des données sensibles
    sodium_memzero(buffer_clear, size_clear);
    free(buffer_clear);
    return OK;
}

void print_entries(const Vault *vault){
    if (vault->entry_count == 0){
        printf("\nCoffre vide\n");
    } else {
        //Pour chaque entrées, on écrit son contenu
        for (size_t i = 0; i < vault->entry_count; i++){
            printf("\nNuméro : %zu\nSite : %s\nIdentifiant : %s\n",i+1, vault->entries[i].site, vault->entries[i].username);
        }
    }
}

error_code ask_entry(Entry *entry_to_complete){
    error_code code;
    memset(entry_to_complete, 0, sizeof(Entry));
    char buffer[MAX_LENGTH_ENTRY];
    char buffer_PW[MAX_LENGTH_PW];
    char choice = 'n';

    //On demande le nom du site et on le stock dans l'entrée
    printf("\nVeuillez entrer le nom du site :\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] == '\0'){
        return ERR_EMPTY_INPUT;
    }
    strcpy(entry_to_complete->site, buffer);

    //Idem avec l'identifiant
    printf("\nVeuillez entrer votre identifiant :\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] == '\0'){
        return ERR_EMPTY_INPUT;
    }
    strcpy(entry_to_complete->username, buffer);

    //On demande si l'utilisateur veut un mdp aléatoire
    printf("Générer un mot de passe ? (o/n)\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    choice = (buffer[0]);
    if (choice != 'n' && choice != 'o'){
        return ERR_INVALID_CHOICE;
    }

    if (choice == 'o'){
        generate_password(buffer_PW);
        strcpy(entry_to_complete->password, buffer_PW);
        printf("Mot de passe généré !\n");
    } else {
        //Sinon on demande le mdp et on le stock dans l'entrée
        printf("\nVeuillez entrer votre mot de passe :\n");
        code = get_password(buffer_PW, MAX_LENGTH_PW);
        if (code != OK){
            sodium_memzero(buffer_PW, MAX_LENGTH_PW);
            sodium_memzero(entry_to_complete, sizeof(Entry));
            return code;
        }
        strcpy(entry_to_complete->password, buffer_PW);
    }

    sodium_memzero(buffer, MAX_LENGTH_ENTRY);
    sodium_memzero(buffer_PW, MAX_LENGTH_PW);
    return OK;
}

error_code ask_entry_number(size_t max_entries, size_t *out_index){
    char buffer[MAX_NUMBER_ENTRY_CAPACITY];
    char *end;

    //Demande du nombre
    printf("Veuillez entrer le numéro de l'entrée :\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';

    //Conversion de str à long
    long chosen_number = strtol(buffer, &end, 10);

    //Vérifications sur l'input
    if (end == buffer){
        return ERR_INVALID_CHOICE;
    }
    if (*end != '\0'){
        return ERR_INVALID_CHOICE;
    }
    if (chosen_number < 1 || chosen_number > (long)max_entries){
        return ERR_INVALID_CHOICE;
    }
    
    *out_index = (size_t)(chosen_number - 1);
    return OK;
}

void print_entry_password(Vault *vault, size_t index){
    printf("\nNuméro : %zu\nSite : %s\nIdentifiant : %s\nMot de passe : %s\n",index+1, vault->entries[index].site, vault->entries[index].username, vault->entries[index].password);
}

error_code edit_entry(Vault *vault, size_t index){
    error_code code;
    char buffer[MAX_LENGTH_ENTRY];
    char buffer_PW[MAX_LENGTH_PW];
    char choice = '\0';

    printf("Pour ne pas modifier, n'entrez rien\n");

    //Modification du site
    printf("Site : [%s]\nModifier : ", vault->entries[index].site);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] != '\0'){
        memcpy(vault->entries[index].site, buffer, sizeof(buffer));
    }

    //Modification de l'identifiant
    printf("Identifiant : [%s]\nModifier : ", vault->entries[index].username);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    if (buffer[0] != '\0'){
        memcpy(vault->entries[index].username, buffer, sizeof(buffer));
    }

    //Modification du mot de passe
    printf("Voulez vous modifier le mot de passe ? (g = générer, s = saisir, rien = ne pas changer)\n");
    if (fgets(buffer, sizeof(buffer), stdin) == NULL){
        return ERR_READ_INTERRUPTED;
    }
    buffer[strcspn(buffer, "\n")] = '\0';
    choice = buffer[0];
    if (choice != '\0' && choice != 's' && choice != 'g'){
        return ERR_INVALID_CHOICE;
    } else if (choice == 's'){
        printf("Veuillez entrer votre nouveau mot de passe :\n");
        code = get_password(buffer_PW, MAX_LENGTH_PW);
        if (code != OK){
            sodium_memzero(buffer_PW, MAX_LENGTH_PW);
            return code;
        }
        memcpy(vault->entries[index].password, buffer_PW, MAX_LENGTH_PW);
    } else if (choice == 'g'){
        generate_password(buffer_PW);
        memcpy(vault->entries[index].password, buffer_PW, MAX_LENGTH_PW);
    }

    sodium_memzero(buffer_PW, MAX_LENGTH_PW);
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
    }
    return "Erreur inconnue\n";
}