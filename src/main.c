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

    if (strcmp(argv[1], "init") == 0){
        char buffer_MPW[MAX_LENGTH_PW];
        code = init_vault(buffer_MPW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
    } else if (strcmp(argv[1], "open") == 0){
        char buffer_MPW[MAX_LENGTH_PW];
        unsigned char key[crypto_secretbox_KEYBYTES];
        unsigned char *clear_buffer = NULL;
        size_t size_clear = 0;

        printf("Mot de passe maître :\n");
        code = get_master_password(buffer_MPW, MAX_LENGTH_PW);
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        code = open_vault(buffer_MPW, key, &clear_buffer, &size_clear);
        sodium_memzero(buffer_MPW, sizeof(buffer_MPW));
        if (code != OK){
            fprintf(stderr, "%s\n", error_message(code));
            return 1;
        }
        printf("%zu octets\n", size_clear);
        sodium_memzero(clear_buffer, size_clear);
        free(clear_buffer);
        sodium_memzero(key, sizeof(key));
        
    } else {
        fprintf(stderr, "Action inconnue. Action possible :\n init\n open\n");
    }
    return 0;
}