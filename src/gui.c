#include "GestionnaireMDP.h"
#include <gtk/gtk.h>

typedef struct{
    GtkWidget *password;
    GtkWidget *error;
    GtkWidget *stack;
    Vault vault;
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];
} AppState;

static void on_unlock(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *data = user_data;

    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size_clear;
    
    //Récupération de la saisie du mdp
    const char *password = gtk_editable_get_text(GTK_EDITABLE(data->password));

    if (password[0] == '\0'){
        gtk_label_set_text(GTK_LABEL(data->error), "Veuillez saisir un mot de passe\n");
        return;
    }

    //Ouverture et déserialisation du coffre
    code = open_vault(password, data->key, &buffer_clear, &size_clear, data->salt);
    gtk_editable_set_text(GTK_EDITABLE(data->password), "");
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(data->error), error_message(code));
        return;
    }
    code = deserialize_vault(&data->vault, buffer_clear, size_clear);
    sodium_memzero(buffer_clear, size_clear);
    free(buffer_clear);
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(data->error), error_message(code));
        sodium_memzero(data->key, crypto_secretbox_KEYBYTES);
        return;
    }

    gtk_stack_set_visible_child_name(GTK_STACK(data->stack), "main");
}

static void on_activate(GtkApplication *app, gpointer user_data){
    AppState *state = user_data;
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "GMDP");
    gtk_window_set_default_size(GTK_WINDOW(window), 400, 300);

    //Création de la pile d'écrans
    GtkWidget *stack = gtk_stack_new();
    gtk_window_set_child(GTK_WINDOW(window), stack);
    state->stack = stack; //SAUVEGARDE DU STACk

    //Création des boxs et initialisation sur le stack
    GtkWidget *box_master_password = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_stack_add_named(GTK_STACK(stack), box_master_password, "unlock");

    GtkWidget *box_main = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_stack_add_named(GTK_STACK(stack), box_main, "main");

    //Création des widgets
    GtkWidget *label_MDPM = gtk_label_new("Mot de passe maître");
    GtkWidget *entry_password = gtk_password_entry_new();
    GtkWidget *button_open = gtk_button_new_with_label("Ouvrir");
    GtkWidget *label_errors = gtk_label_new("");

    GtkWidget *test = gtk_label_new("Écran principal"); //A MODIFIER POUR LA SUITE

    //Création des actions
    g_signal_connect(button_open, "clicked", G_CALLBACK(on_unlock), state);
    g_signal_connect(entry_password, "activate", G_CALLBACK(on_unlock), state);

    //Ajout des données à renvoyer
    state->password = entry_password;
    state->error = label_errors;

    //Ajout des widgets dans la box
    gtk_box_append(GTK_BOX(box_master_password), label_MDPM);
    gtk_box_append(GTK_BOX(box_master_password), entry_password);
    gtk_box_append(GTK_BOX(box_master_password), button_open);
    gtk_box_append(GTK_BOX(box_master_password), label_errors);

    gtk_box_append(GTK_BOX(box_main), test); //A MODIFIER POUR LA SUITE

    //Marges
    gtk_widget_set_margin_top(box_master_password, 20);
    gtk_widget_set_margin_bottom(box_master_password, 20);
    gtk_widget_set_margin_start(box_master_password, 20);
    gtk_widget_set_margin_end(box_master_password, 20);
    
    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char *argv[]){
    if (sodium_init() < 0) {
        fprintf(stderr, "Erreur : impossible d'initialiser sodium\n");
        return 1;
    }

    AppState state = {0};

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