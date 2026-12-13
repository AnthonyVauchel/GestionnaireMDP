#include "gui.h"

static void on_unlock(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;

    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size_clear;
    
    //Récupération de la saisie du mdp
    const char *password = gtk_editable_get_text(GTK_EDITABLE(state->password));

    if (password[0] == '\0'){
        gtk_label_set_text(GTK_LABEL(state->error), "Veuillez saisir un mot de passe\n");
        return;
    }

    //Ouverture et déserialisation du coffre
    code = open_vault(password, state->key, &buffer_clear, &size_clear, state->salt);
    gtk_editable_set_text(GTK_EDITABLE(state->password), "");
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->error), error_message(code));
        return;
    }
    code = deserialize_vault(&state->vault, buffer_clear, size_clear);
    sodium_memzero(buffer_clear, size_clear);
    free(buffer_clear);
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->error), error_message(code));
        sodium_memzero(state->key, crypto_secretbox_KEYBYTES);
        return;
    }

    //Affichage des entrées
    fill_entries_list(state);
    
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

GtkWidget *build_unlock_page(AppState *state){
    GtkWidget *box_master_password = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);

    //Création des widgets
    GtkWidget *label_MDPM = gtk_label_new("Mot de passe maître");
    GtkWidget *entry_password = gtk_password_entry_new();
    GtkWidget *button_open = gtk_button_new_with_label("Ouvrir");
    GtkWidget *label_errors = gtk_label_new("");

    //Ajout de l'option pour afficher le mdp
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_password), TRUE);

    //Rangement des widgets dans state
    state->password = entry_password;
    state->error = label_errors;

    //Création des actions
    g_signal_connect(button_open, "clicked", G_CALLBACK(on_unlock), state);
    g_signal_connect(entry_password, "activate", G_CALLBACK(on_unlock), state);

    //Ajout des widgets dans la box
    gtk_box_append(GTK_BOX(box_master_password), label_MDPM);
    gtk_box_append(GTK_BOX(box_master_password), entry_password);
    gtk_box_append(GTK_BOX(box_master_password), button_open);
    gtk_box_append(GTK_BOX(box_master_password), label_errors);

    //Marges
    gtk_widget_set_margin_top(box_master_password, 20);
    gtk_widget_set_margin_bottom(box_master_password, 20);
    gtk_widget_set_margin_start(box_master_password, 20);
    gtk_widget_set_margin_end(box_master_password, 20);

    return box_master_password;
}