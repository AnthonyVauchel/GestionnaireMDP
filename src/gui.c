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
    Vault vault;
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char salt[crypto_pwhash_SALTBYTES];
} AppState;

static void fill_entries_list(AppState *state);

static void on_show_password(GtkWidget *button, gpointer user_data){
    AppState *state = user_data;
    char buffer[MAX_LENGTH_PW + sizeof("Mot de passe : ")];
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));
    GtkWidget *label_password = g_object_get_data(G_OBJECT(button), "label_password");

    if (ind >= state->vault.entry_count){
        return;
    }

    if (gtk_label_get_text(GTK_LABEL(label_password))[0] == '\0'){
        snprintf(buffer, sizeof(buffer), "Mot de passe : %s", state->vault.entries[ind].password);
        gtk_label_set_text(GTK_LABEL(label_password), buffer);
        gtk_button_set_label(GTK_BUTTON(button), "Masquer");
    } else {
        gtk_label_set_text(GTK_LABEL(label_password), "");
        gtk_button_set_label(GTK_BUTTON(button), "Afficher");
    }
}

static void on_delete_entry(GtkWidget *button, gpointer user_data){
    error_code code;
    AppState *state = user_data;
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));
    code = remove_entry(&state->vault, ind);
    if (code != OK){
        g_printerr("%s\n", error_message(code));
        return;
    }
    code = save_vault(&state->vault, state->key, state->salt);
    if (code != OK){
        g_printerr("%s\n", error_message(code));
        return;
    }
    fill_entries_list(state);
}

static void fill_entries_list(AppState *state){
    gtk_list_box_remove_all(GTK_LIST_BOX(state->list));
    char buffer[MAX_LENGTH_ENTRY*2 + sizeof("Site : \nIdentifiant : \n")];
    if (state->vault.entry_count == 0){
        GtkWidget *label_empty_vault = gtk_label_new("Coffre vide");
        gtk_list_box_append(GTK_LIST_BOX(state->list), label_empty_vault);
    } else {
        for (size_t i = 0; i < state->vault.entry_count; i++){
            GtkWidget *box_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
            GtkWidget *box_text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);


            snprintf(buffer, sizeof(buffer), "Site : %s", state->vault.entries[i].site);
            GtkWidget *label_site = gtk_label_new(buffer);
            snprintf(buffer, sizeof(buffer), "Identifiant : %s", state->vault.entries[i].username);
            GtkWidget *label_username = gtk_label_new(buffer);
            GtkWidget *label_password = gtk_label_new("");

            gtk_box_append(GTK_BOX(box_text), label_site);
            gtk_box_append(GTK_BOX(box_text), label_username);
            gtk_box_append(GTK_BOX(box_text), label_password);

            GtkWidget *button_show = gtk_button_new_with_label("Afficher");
            GtkWidget *button_delete = gtk_button_new_with_label("Supprimer");
            gtk_widget_set_valign(button_show, GTK_ALIGN_CENTER);
            gtk_widget_set_valign(button_delete, GTK_ALIGN_CENTER);

            g_object_set_data(G_OBJECT(button_show), "index", GSIZE_TO_POINTER(i));
            g_object_set_data(G_OBJECT(button_show), "label_password", label_password);
            g_object_set_data(G_OBJECT(button_delete), "index", GSIZE_TO_POINTER(i));

            g_signal_connect(button_show, "clicked", G_CALLBACK(on_show_password), state);
            g_signal_connect(button_delete, "clicked", G_CALLBACK(on_delete_entry), state);

            gtk_box_append(GTK_BOX(box_row), box_text);
            gtk_box_append(GTK_BOX(box_row), button_show);
            gtk_box_append(GTK_BOX(box_row), button_delete);

            gtk_list_box_append(GTK_LIST_BOX(state->list), box_row);

            gtk_widget_set_hexpand(box_text, TRUE);
            gtk_label_set_xalign(GTK_LABEL(label_site), 0);
            gtk_label_set_xalign(GTK_LABEL(label_username), 0);
            gtk_label_set_xalign(GTK_LABEL(label_password), 0);
        }
    }
}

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

    //Affichage des entrées
    fill_entries_list(data);
    
    gtk_stack_set_visible_child_name(GTK_STACK(data->stack), "main");
}

static GtkWidget *build_unlock_page(AppState *state){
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

    //Ajout de la nouvelle entrée
    code = add_entry_vault(&state->vault, &to_add);
    sodium_memzero(&to_add, sizeof(to_add));
    if (code != OK){
        gtk_label_set_text(GTK_LABEL(state->add_error), error_message(code));
        return;
    }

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

    //Retour à l'écran principal
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "main");
}

static void on_generate_password(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    char buffer_password[LENGTH_RANDOM_PW + 1];
    generate_password(buffer_password);
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), buffer_password);
    sodium_memzero(buffer_password, sizeof(buffer_password));
}

static GtkWidget *build_add_page(AppState *state){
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

    //Connexion des boutons*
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

static void on_go_add(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "add");
}

static GtkWidget *build_main_page(AppState *state){
    //Création de la box
    GtkWidget *box_main = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);

    //Création du bouton d'ajout d'entrée
    GtkWidget *button_add = gtk_button_new_with_label("Ajouter");
    g_signal_connect(button_add, "clicked", G_CALLBACK(on_go_add), state);
    
    //Création du conteneur des entrées
    GtkWidget *defilable_entries = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(defilable_entries, TRUE);

    //Création de la list
    GtkWidget *list_entries = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(defilable_entries), list_entries);

    //Rangement des widgets dans state
    state->list = list_entries;
   
    //Ajout du bouton et de la zone défilable dans la box
    gtk_box_append(GTK_BOX(box_main), button_add);
    gtk_box_append(GTK_BOX(box_main), defilable_entries);

    //Marges
    gtk_widget_set_margin_top(box_main, 20);
    gtk_widget_set_margin_bottom(box_main, 20);
    gtk_widget_set_margin_start(box_main, 20);
    gtk_widget_set_margin_end(box_main, 20);

    return box_main;
}

static void on_activate(GtkApplication *app, gpointer user_data){
    AppState *state = user_data;
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "GMDP");
    gtk_window_set_default_size(GTK_WINDOW(window), 400, 300);

    GtkWidget *stack = gtk_stack_new();
    gtk_window_set_child(GTK_WINDOW(window), stack);
    state->stack = stack; //SAUVEGARDE DU STACk

    GtkWidget *box_master_password = build_unlock_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_master_password, "unlock");

    GtkWidget *box_main = build_main_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_main, "main");

    GtkWidget *box_add = build_add_page(state);
    gtk_stack_add_named(GTK_STACK(stack), box_add, "add");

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