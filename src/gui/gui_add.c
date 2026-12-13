#include "gui.h"

static void on_save_entry(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    error_code code;

    //Lecture des entrées
    const char* site = gtk_editable_get_text(GTK_EDITABLE(state->add_site));
    const char* username = gtk_editable_get_text(GTK_EDITABLE(state->add_username));
    const char* password = gtk_editable_get_text(GTK_EDITABLE(state->add_password));

    //Vérification que tout est bien remplis
    if (site[0] == '\0' || username[0] == '\0' || password[0] == '\0'){
        gtk_label_set_text(GTK_LABEL(state->add_error), "Erreur : une entrée est vide");
        return;
    }

    //Vérif que le mdp n'est pas trop long
    if (strlen(password) >= MAX_LENGTH_PW){
        gtk_label_set_text(GTK_LABEL(state->add_error), "Erreur : mot de passe trop long");
        return;
    }

    //Création de la nouvelle entrée
    Entry to_add = {0};
    snprintf(to_add.site, sizeof(to_add.site), "%s", site);
    snprintf(to_add.username, sizeof(to_add.username), "%s", username);
    snprintf(to_add.password, sizeof(to_add.password), "%s", password);

    //Si il y a un indice d'edit alors on est en mode edit, sinon on add
    if(state->edit_index == -1){
        //Ajout de la nouvelle entrée
        code = add_entry_vault(&state->vault, &to_add);
        if (code != OK){
            sodium_memzero(&to_add, sizeof(to_add));
            gtk_label_set_text(GTK_LABEL(state->add_error), error_message(code));
            return;
        }
    } else {
        state->vault.entries[state->edit_index] = to_add;
    }
    sodium_memzero(&to_add, sizeof(to_add));
    

    //Sauvegarde du coffre
    code = save_vault(&state->vault, state->key, state->salt);
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->add_error), error_message(code));
        return;
    }

    //Nettoyage des champs de saisie
    gtk_editable_set_text(GTK_EDITABLE(state->add_site), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_username), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), "");

    //Nettoyage du label d'erreur
    gtk_label_set_text(GTK_LABEL(state->add_error), "");

    //Reset de l'indice de l'edit
    state->edit_index = -1;

    //Remplissage avec la nouvelle entrée
    fill_entries_list(state);

    //Retour à l'écran principal
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

static void on_cancel_add(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;

    //Nettoyage des champs de saisie
    gtk_editable_set_text(GTK_EDITABLE(state->add_site), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_username), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), "");

    //Nettoyage du label d'erreur
    gtk_label_set_text(GTK_LABEL(state->add_error), "");

    //Reset de l'indice de l'edit
    state->edit_index = -1;

    //Retour à l'écran principal
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

static void on_generate_password(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    char buffer_password[LENGTH_RANDOM_PW + 1];

    generate_password(buffer_password);

    //Remplissage du mdp
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), buffer_password);
    sodium_memzero(buffer_password, sizeof(buffer_password));
}

GtkWidget *build_add_page(AppState *state){
    //Création de la box
    GtkWidget *box_add = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    GtkWidget *box_password = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    //Création des labels
    GtkWidget *label_site = gtk_label_new("Site : ");
    GtkWidget *label_username = gtk_label_new("Identifiant : ");
    GtkWidget *label_password = gtk_label_new("Mot de passe : ");
    GtkWidget *label_error = gtk_label_new("");

    //Création des entrys et limitation de la taille
    GtkWidget *entry_site = gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(entry_site), MAX_LENGTH_ENTRY - 1);
    GtkWidget *entry_username = gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(entry_username), MAX_LENGTH_ENTRY - 1);
    GtkWidget *entry_password = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_password), TRUE);

    //Ajout des données dans l'état
    state->add_site = entry_site;
    state->add_username = entry_username;
    state->add_password = entry_password;
    state->add_error = label_error;

    //Création des boutons
    GtkWidget *button_generate = gtk_button_new_with_label("Générer");
    GtkWidget *button_confirm = gtk_button_new_with_label("Enregistrer");
    GtkWidget *button_cancel = gtk_button_new_with_label("Annuler");

    gtk_box_append(GTK_BOX(box_password), entry_password);
    gtk_box_append(GTK_BOX(box_password), button_generate);
    gtk_widget_set_hexpand(entry_password, TRUE);

    //Connexion des boutons
    g_signal_connect(button_generate, "clicked", G_CALLBACK(on_generate_password), state);
    g_signal_connect(button_confirm, "clicked", G_CALLBACK(on_save_entry), state);
    g_signal_connect(button_cancel, "clicked", G_CALLBACK(on_cancel_add), state);

    //Ajout des widgets dans la box
    gtk_box_append(GTK_BOX(box_add), label_site);
    gtk_box_append(GTK_BOX(box_add), entry_site);
    gtk_box_append(GTK_BOX(box_add), label_username);
    gtk_box_append(GTK_BOX(box_add), entry_username);
    gtk_box_append(GTK_BOX(box_add), label_password);
    gtk_box_append(GTK_BOX(box_add), box_password);
    gtk_box_append(GTK_BOX(box_add), label_error);
    gtk_box_append(GTK_BOX(box_add), button_confirm);
    gtk_box_append(GTK_BOX(box_add), button_cancel);

    //Marges
    gtk_widget_set_margin_top(box_add, 20);
    gtk_widget_set_margin_bottom(box_add, 20);
    gtk_widget_set_margin_start(box_add, 20);
    gtk_widget_set_margin_end(box_add, 20);

    return box_add;
}