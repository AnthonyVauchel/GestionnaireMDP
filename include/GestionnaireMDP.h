#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <termios.h>
#include <unistd.h>

int get_master_password(char *buffer, size_t size);
int derivate_key(const char *password, const unsigned char *salt, unsigned char *key);