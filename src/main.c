#include <sodium.h>

int main(void)
{
    if (sodium_init() < 0) {
        printf("Erreur : Impossible d'initialiser sodium\n");
        return 1;
    }
    return 0;
}