#include "gui.h"

static void on_activate(GtkApplication *app, gpointer user_data){
    //Initialisation de la fenêtre
    AppState *state = user_data;
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "GMDP");
    gtk_window_set_default_size(GTK_WINDOW(window), 600, 500);

    //Initialisation et sauvegarde du stack
    GtkWidget *stack = gtk_stack_new();
    gtk_window_set_child(GTK_WINDOW(window), stack);
    state->stack = stack;

    //Création des fenêtres
    GtkWidget *box_create_password = build_create_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_create_password, "create");

    GtkWidget *box_master_password = build_unlock_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_master_password, "unlock");

    GtkWidget *box_main = build_main_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_main, "main");

    GtkWidget *box_add = build_add_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_add, "add");

    GtkWidget *box_passwd = build_passwd_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_passwd, "passwd");

    //Affichage de la première fenêtre selon si le coffre est déjà créé ou non
    if (exists_vault()){
        gtk_stack_set_visible_child_name(GTK_STACK(stack), "unlock");
    } else {
        gtk_stack_set_visible_child_name(GTK_STACK(stack), "create");
    }

    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char *argv[]){
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    error_code code = init_vault_paths();
    if (code != OK){
        fprintf(stderr, "%s\n", error_message(code));
        return 1;
    }

    AppState state = {0};
    state.edit_index = -1;

    //Initialisation de l'app
    GtkApplication *app = gtk_application_new("atx.application", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), &state);
    int status = g_application_run(G_APPLICATION(app), argc, argv);

    //Nettoyage
    free_vault(&state.vault);
    sodium_memzero(state.key, crypto_secretbox_KEYBYTES);
    g_object_unref(app);
    return status;
}