#include "GestionnaireMDP.h"
#include <gtk/gtk.h>

typedef struct{
    GtkWidget *password;
    GtkWidget *error;
    GtkWidget *stack;
    GtkWidget *list;
    GtkWidget *add_site;
    GtkWidget *add_username;
    GtkWidget *add_password;
    GtkWidget *add_error;
    GtkWidget *create_password;
    GtkWidget *create_confirm;
    GtkWidget *create_error;
    GtkWidget *current_master_pw;
    GtkWidget *new_master_pw;
    GtkWidget *new_confirm;
    GtkWidget *new_errors;
    GtkWidget *searchbar;
    Vault vault;
    size_t pending_delete;
    int edit_index;
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];
} AppState;

void fill_entries_list(AppState *state);
GtkWidget *build_unlock_page(AppState *state);
GtkWidget *build_add_page(AppState *state);
GtkWidget *build_main_page(AppState *state);
GtkWidget *build_create_page(AppState *state);
GtkWidget *build_passwd_page(AppState *state);