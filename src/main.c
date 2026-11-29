#include "GestionnaireMDP.h"

int main(void)
{
    if (sodium_init() < 0) {
        printf("Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    error_code code;
    char buffer[MAX_LENGTH_PW];

    code = init(buffer);
    if (code != OK){
        printf("%s", error_message(code));
    }

    code = init(buffer);
    if (code != OK){
        printf("%s", error_message(code));
    }

    return 0;
}