#include "gui.h"

static void on_change_passwd(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    error_code code;
    unsigned char *buffer_clear = NULL;
    size_t size_clear = 0;
    
    //Lecture des entrées
    const char* current_pw = gtk_editable_get_text(GTK_EDITABLE(state->current_master_pw));
    const char* new_pw = gtk_editable_get_text(GTK_EDITABLE(state->new_master_pw));
    const char* confirm = gtk_editable_get_text(GTK_EDITABLE(state->new_confirm));

    //Vérifications
    if (current_pw[0] == '\0' || new_pw[0] == '\0' || confirm[0] == '\0'){
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : une entrée est vide");
        return;
    }
    if (strcmp(new_pw, confirm) != 0){
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : les entrées du nouveau mot de passe et de la confirmation ne sont pas identiques");
        return;
    }
    if (strcmp(new_pw, current_pw) == 0){
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : le nouveau mot de passe est identique à l'ancien");
        return;
    }
    if (strlen(new_pw) < MIN_LENGTH_PW){
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : le nouveau mot de passe est trop court");
        return;
    }
    if (strlen(new_pw) >= MAX_LENGTH_PW){
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : le nouveau mot de passe est trop long");
        return;
    }

    //Vérification de l'ancien mdp
    unsigned char buffer_salt[crypto_pwhash_SALTBYTES];
    unsigned char buffer_key[crypto_secretbox_KEYBYTES];
    code = open_vault(current_pw, buffer_key, &buffer_clear, &size_clear, buffer_salt);
    sodium_memzero(buffer_clear, size_clear);
    free(buffer_clear);
    if (code != OK){
        sodium_memzero(buffer_key, sizeof(buffer_clear));
        gtk_label_set_text(GTK_LABEL(state->new_errors), "Erreur : mot de passe incorrect");
        return;
    }

    //Création sel/clé
    randombytes_buf(buffer_salt, crypto_pwhash_SALTBYTES);
    char buffer_pw[MAX_LENGTH_PW];
    snprintf(buffer_pw, sizeof(buffer_pw), "%s", new_pw);
    code = derivate_key(buffer_pw, buffer_salt, buffer_key);
    sodium_memzero(buffer_pw, MAX_LENGTH_PW);
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->new_errors), error_message(code));
        return;
    }

    //Sauvegarde
    code = save_vault(&state->vault, buffer_key, buffer_salt);
    if (code != OK){
        sodium_memzero(buffer_salt, crypto_pwhash_SALTBYTES);
        sodium_memzero(buffer_key, crypto_secretbox_KEYBYTES);
        gtk_label_set_text(GTK_LABEL(state->new_errors), error_message(code));
        return;
    }
    memcpy(state->salt, buffer_salt, crypto_pwhash_SALTBYTES);
    memcpy(state->key, buffer_key, crypto_secretbox_KEYBYTES);

    //Nettoyage
    sodium_memzero(buffer_salt, crypto_pwhash_SALTBYTES);
    sodium_memzero(buffer_key, crypto_secretbox_KEYBYTES);
    gtk_editable_set_text(GTK_EDITABLE(state->current_master_pw), "");
    gtk_editable_set_text(GTK_EDITABLE(state->new_master_pw), "");
    gtk_editable_set_text(GTK_EDITABLE(state->new_confirm), "");
    gtk_label_set_text(GTK_LABEL(state->new_errors), "");

    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

static void on_cancel_passwd(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;

    //Nettoyage
    gtk_editable_set_text(GTK_EDITABLE(state->current_master_pw), "");
    gtk_editable_set_text(GTK_EDITABLE(state->new_master_pw), "");
    gtk_editable_set_text(GTK_EDITABLE(state->new_confirm), "");
    gtk_label_set_text(GTK_LABEL(state->new_errors), "");
    
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

GtkWidget *build_passwd_page(AppState *state){
    GtkWidget *box_master_password = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    GtkWidget *box_buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    //Création des widgets
    GtkWidget *label_actual_pw = gtk_label_new("Mot de passe actuel");
    GtkWidget *label_new_pw = gtk_label_new("Nouveau mot de passe");
    GtkWidget *label_confirm = gtk_label_new("Confirmation");
    GtkWidget *label_errors = gtk_label_new("");
    GtkWidget *entry_actual_pw = gtk_password_entry_new();
    GtkWidget *entry_new_pw = gtk_password_entry_new();
    GtkWidget *entry_confirm = gtk_password_entry_new();
    GtkWidget *button_confirm = gtk_button_new_with_label("Valider");
    GtkWidget *button_cancel = gtk_button_new_with_label("Annuler");

    //Ajout de l'option pour afficher le mdp
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_actual_pw), TRUE);
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_new_pw), TRUE);
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_confirm), TRUE);

    //Rangement des widgets dans state
    state->current_master_pw = entry_actual_pw;
    state->new_master_pw = entry_new_pw;
    state->new_confirm = entry_confirm;
    state->new_errors = label_errors;

    //Création des actions
    g_signal_connect(button_confirm, "clicked", G_CALLBACK(on_change_passwd), state);
    g_signal_connect(button_cancel, "clicked", G_CALLBACK(on_cancel_passwd), state);

    //Ajout des widgets dans la box
    gtk_box_append(GTK_BOX(box_buttons), button_confirm);
    gtk_box_append(GTK_BOX(box_buttons), button_cancel);

    gtk_box_append(GTK_BOX(box_master_password), label_actual_pw);
    gtk_box_append(GTK_BOX(box_master_password), entry_actual_pw);
    gtk_box_append(GTK_BOX(box_master_password), label_new_pw);
    gtk_box_append(GTK_BOX(box_master_password), entry_new_pw);
    gtk_box_append(GTK_BOX(box_master_password), label_confirm);
    gtk_box_append(GTK_BOX(box_master_password), entry_confirm);
    gtk_box_append(GTK_BOX(box_master_password), label_errors);
    gtk_box_append(GTK_BOX(box_master_password), box_buttons);

    //Marges
    gtk_widget_set_margin_top(box_master_password, 20);
    gtk_widget_set_margin_bottom(box_master_password, 20);
    gtk_widget_set_margin_start(box_master_password, 20);
    gtk_widget_set_margin_end(box_master_password, 20);

    return box_master_password;
}