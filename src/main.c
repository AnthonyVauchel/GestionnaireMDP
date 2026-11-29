#include "GestionnaireMDP.h"

int main(void)
{
    if (sodium_init() < 0) {
        printf("Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    char buffer[256];
    init(buffer);
   
    return 0;
}