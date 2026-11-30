#include "GestionnaireMDP.h"

int main(void)
{
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    error_code code;
    char buffer[MAX_LENGTH_PW];

    code = init_vault(buffer);
    if (code != OK) {
        fprintf(stderr, "%s", error_message(code));
    }
    sodium_memzero(buffer, sizeof(buffer));

    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char *clear = NULL;
    size_t size_clear = 0;
    char pw[MAX_LENGTH_PW];

    printf("Mot de passe maître :\n");
    code = get_master_password(pw, sizeof(pw));

    code = open_vault(pw, key, &clear, &size_clear);
    sodium_memzero(pw, sizeof(pw));
    if (code != OK) {
        fprintf(stderr, "%s", error_message(code));
        sodium_memzero(key, sizeof(key));
        return 1;
    }

    printf("%zu octets\n", size_clear);

    return 0;
}