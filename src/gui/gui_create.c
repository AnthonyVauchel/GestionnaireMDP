#include "gui.h"

static void on_create_vault(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    error_code code;
    char buffer[MAX_LENGTH_PW];

    const char *password = gtk_editable_get_text(GTK_EDITABLE(state->create_password));
    const char *confirm = gtk_editable_get_text(GTK_EDITABLE(state->create_confirm));

    //Vérifications
    if (password[0] == '\0' || confirm[0] == '\0'){
        gtk_label_set_text(GTK_LABEL(state->create_error), "Erreur : une entrée est vide");
        return;
    }
    if (strcmp(password, confirm) != 0){
        gtk_label_set_text(GTK_LABEL(state->create_error), "Erreur : les deux saisies ne sont pas identiques");
        return;
    }
    if (strlen(password) < MIN_LENGTH_PW){
        gtk_label_set_text(GTK_LABEL(state->create_error), "Erreur : le mot de passe entré est trop court");
        return;
    }

    snprintf(buffer, sizeof(buffer), "%s", password);

    //Initialisation du coffre
    code = init_vault(buffer);
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->create_error), error_message(code));
        return;
    }

    //Nettoyage
    gtk_editable_set_text(GTK_EDITABLE(state->create_password), "");
    gtk_editable_set_text(GTK_EDITABLE(state->create_confirm), "");

    //On met à l'écran de connexion
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "unlock");
    gtk_label_set_text(GTK_LABEL(state->error), "Coffre créé, entrez votre mot de passe");
}

GtkWidget *build_create_page(AppState *state){
    GtkWidget *box_create_password = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);

    //Création des widgets
    GtkWidget *label_no_vault = gtk_label_new("Veuillez créer votre mot de passe maître");
    GtkWidget *entry_password = gtk_password_entry_new();
    GtkWidget *label_confirm = gtk_label_new("Veuillez confirmer");
    GtkWidget *entry_confirm = gtk_password_entry_new();
    GtkWidget *button_create = gtk_button_new_with_label("Créer le coffre");
    GtkWidget *label_error = gtk_label_new("");


    //Ajout de l'option pour afficher le mdp
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry_password), TRUE);

    //Rangement des widgets dans state
    state->create_password = entry_password;
    state->create_confirm = entry_confirm;
    state->create_error = label_error;

    //Création des actions
    g_signal_connect(button_create, "clicked", G_CALLBACK(on_create_vault), state);

    //Ajout des widgets dans la box
    gtk_box_append(GTK_BOX(box_create_password), label_no_vault);
    gtk_box_append(GTK_BOX(box_create_password), entry_password);
    gtk_box_append(GTK_BOX(box_create_password), label_confirm);
    gtk_box_append(GTK_BOX(box_create_password), entry_confirm);
    gtk_box_append(GTK_BOX(box_create_password), button_create);
    gtk_box_append(GTK_BOX(box_create_password), label_error);

    //Marges
    gtk_widget_set_margin_top(box_create_password, 20);
    gtk_widget_set_margin_bottom(box_create_password, 20);
    gtk_widget_set_margin_start(box_create_password, 20);
    gtk_widget_set_margin_end(box_create_password, 20);

    return box_create_password;
}