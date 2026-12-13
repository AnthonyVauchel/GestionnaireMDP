#include "gui.h"

static void on_show_password(GtkWidget *button, gpointer user_data){
    AppState *state = user_data;
    char buffer[MAX_LENGTH_PW + sizeof("Mot de passe : ")];

    //Récupération l'indice de l'entrée choisie et son label
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));
    GtkWidget *label_password = g_object_get_data(G_OBJECT(button), "label_password");

    if (ind >= state->vault.entry_count){
        return;
    }

    //Si le label n'est pas vide, on affiche le mdp, sinon on le cache
    if (gtk_label_get_text(GTK_LABEL(label_password))[0] == '\0'){
        snprintf(buffer, sizeof(buffer), "Mot de passe : %s", state->vault.entries[ind].password);
        gtk_label_set_text(GTK_LABEL(label_password), buffer);
        gtk_button_set_label(GTK_BUTTON(button), "Masquer");
    } else {
        gtk_label_set_text(GTK_LABEL(label_password), "");
        gtk_button_set_label(GTK_BUTTON(button), "Afficher");
    }
}

//-----SUPPRESSION-----
static void on_delete_confirmation(GObject *source, GAsyncResult *result, gpointer user_data){
    AppState *state = user_data;
    error_code code;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(source), result, NULL);

    //Si choix = confirmer
    if (choice == 0){
        //Suppression
        code = remove_entry(&state->vault, state->pending_delete);
        if (code != OK){
            g_printerr("%s\n", error_message(code));
            return;
        }

        //Sauvegarde
        code = save_vault(&state->vault, state->key, state->salt);
        if (code != OK){
            g_printerr("%s\n", error_message(code));
            return;
        }

        //Mise à jour de l'interface graphique
        fill_entries_list(state);
    }
}

static void on_delete_entry(GtkWidget *button, gpointer user_data){
    AppState *state = user_data;

    //Récupération de l'indide de l'entrée à supprimer
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));

    //On sauvegarde l'indice de l'entrée à supprimer
    state->pending_delete = ind;

    //Création de la boîte de dialogue et des boutons
    GtkAlertDialog *dialog_confirm = gtk_alert_dialog_new("Supprimer l'entrée %s ?", state->vault.entries[ind].site);
    const char *buttons_dialog_confirm[] = {"Confirmer", "Annuler", NULL};
    gtk_alert_dialog_set_buttons(dialog_confirm, buttons_dialog_confirm);
    gtk_alert_dialog_choose(dialog_confirm, GTK_WINDOW(gtk_widget_get_root(button)), NULL, on_delete_confirmation, state);
    g_object_unref(dialog_confirm);
}

//-----COPIE-----
static void on_copy_password(GtkWidget *button, gpointer user_data){
    AppState *state = user_data;

    //Récupération de l'indice
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));

    //Copie du mot de passe de l'entré i dans le press-papier
    GdkClipboard *clipboard = gtk_widget_get_clipboard(button);
    gdk_clipboard_set_text(clipboard, state->vault.entries[ind].password);
}

//-----MODIFICATION-----
static void on_go_edit(GtkWidget *button, gpointer user_data){
    AppState *state = user_data;
    
    //Récupération de l'indice
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(button), "index"));
    state->edit_index = ind;

    //Remplissage des entrées déjà connues
    gtk_editable_set_text(GTK_EDITABLE(state->add_site), state->vault.entries[ind].site);
    gtk_editable_set_text(GTK_EDITABLE(state->add_username), state->vault.entries[ind].username);
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), state->vault.entries[ind].password);

    //Aller sur la fenêtre d'ajout
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "add");
}

//-----AJOUT-----
static void on_go_add(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "add");
}

//-----DECONNEXION-----
static void on_lock(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;

    //Nettoyage et remise à l'écran unlock
    sodium_memzero(state->key, sizeof(state->key));
    free_vault(&state->vault);
    gtk_list_box_remove_all(GTK_LIST_BOX(state->list));
    gtk_editable_set_text(GTK_EDITABLE(state->add_site), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_username), "");
    gtk_editable_set_text(GTK_EDITABLE(state->add_password), "");
    gtk_editable_set_text(GTK_EDITABLE(state->searchbar), "");
    state->edit_index = -1;
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "unlock");
}

//-----FILTRAGE-----
static void on_searchbar_change(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    gtk_list_box_invalidate_filter(GTK_LIST_BOX(state->list));
}

static gboolean filter_entries(GtkListBoxRow *row, gpointer user_data){
    AppState *state = user_data;
    size_t ind = GPOINTER_TO_SIZE(g_object_get_data(G_OBJECT(gtk_list_box_row_get_child(row)), "index"));

    const char *searched = gtk_editable_get_text(GTK_EDITABLE(state->searchbar));

    if (searched[0] == '\0'){
        return TRUE;
    }
    if (state->vault.entry_count == 0){
        return TRUE;
    }

    //On retourne vrai si le site ou l'identifiant de la ligne contient l'élément recherché
    return strstr(state->vault.entries[ind].site, searched) || strstr(state->vault.entries[ind].username, searched);
}

//-----MODIF MPW-----
static void on_click_passwd(GtkWidget *button, gpointer user_data){
    (void)button;
    AppState *state = user_data;
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "passwd");
}

//-----REMPLISSAGE-----
void fill_entries_list(AppState *state){
    //Nettoyage de la liste
    gtk_list_box_remove_all(GTK_LIST_BOX(state->list));

    char buffer[MAX_LENGTH_ENTRY*2 + sizeof("Site : \nIdentifiant : \n")];

    //Si coffre vide, on affiche un message
    if (state->vault.entry_count == 0){
        GtkWidget *label_empty_vault = gtk_label_new("Coffre vide");
        gtk_list_box_append(GTK_LIST_BOX(state->list), label_empty_vault);
    } else {
        for (size_t i = 0; i < state->vault.entry_count; i++){
            //Création des box
            GtkWidget *box_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
            GtkWidget *box_text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);

            //Affichage des données
            snprintf(buffer, sizeof(buffer), "Site : %s", state->vault.entries[i].site);
            GtkWidget *label_site = gtk_label_new(buffer);
            snprintf(buffer, sizeof(buffer), "Identifiant : %s", state->vault.entries[i].username);
            GtkWidget *label_username = gtk_label_new(buffer);
            GtkWidget *label_password = gtk_label_new("");

            gtk_box_append(GTK_BOX(box_text), label_site);
            gtk_box_append(GTK_BOX(box_text), label_username);
            gtk_box_append(GTK_BOX(box_text), label_password);

            //Création des boutons
            GtkWidget *button_copy = gtk_button_new_with_label("Copier");
            GtkWidget *button_show = gtk_button_new_with_label("Afficher");
            GtkWidget *button_edit = gtk_button_new_with_label("Modifier");
            GtkWidget *button_delete = gtk_button_new_with_label("Supprimer");
            gtk_widget_set_valign(button_copy, GTK_ALIGN_CENTER);
            gtk_widget_set_valign(button_show, GTK_ALIGN_CENTER);
            gtk_widget_set_valign(button_edit, GTK_ALIGN_CENTER);
            gtk_widget_set_valign(button_delete, GTK_ALIGN_CENTER);

            //Connexion des données aux boutons et lignes
            g_object_set_data(G_OBJECT(box_row), "index", GSIZE_TO_POINTER(i));
            g_object_set_data(G_OBJECT(button_copy), "index", GSIZE_TO_POINTER(i));
            g_object_set_data(G_OBJECT(button_show), "index", GSIZE_TO_POINTER(i));
            g_object_set_data(G_OBJECT(button_show), "label_password", label_password);
            g_object_set_data(G_OBJECT(button_edit), "index", GSIZE_TO_POINTER(i));
            g_object_set_data(G_OBJECT(button_delete), "index", GSIZE_TO_POINTER(i));

            //Connexion des actions aux boutons
            g_signal_connect(button_copy, "clicked", G_CALLBACK(on_copy_password), state);
            g_signal_connect(button_show, "clicked", G_CALLBACK(on_show_password), state);
            g_signal_connect(button_edit, "clicked", G_CALLBACK(on_go_edit), state);
            g_signal_connect(button_delete, "clicked", G_CALLBACK(on_delete_entry), state);

            gtk_box_append(GTK_BOX(box_row), box_text);
            gtk_box_append(GTK_BOX(box_row), button_copy);
            gtk_box_append(GTK_BOX(box_row), button_show);
            gtk_box_append(GTK_BOX(box_row), button_edit);
            gtk_box_append(GTK_BOX(box_row), button_delete);

            gtk_list_box_append(GTK_LIST_BOX(state->list), box_row);

            gtk_widget_set_hexpand(box_text, TRUE);
            gtk_label_set_xalign(GTK_LABEL(label_site), 0);
            gtk_label_set_xalign(GTK_LABEL(label_username), 0);
            gtk_label_set_xalign(GTK_LABEL(label_password), 0);
        }
    }
}

GtkWidget *build_main_page(AppState *state){
    //Création de la box
    GtkWidget *box_main = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    GtkWidget *box_buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);

    //Création de la searchbar
    GtkWidget *searchbar = gtk_search_entry_new();
    g_signal_connect(searchbar, "search-changed", G_CALLBACK(on_searchbar_change), state);

    //Création des boutons + connexion action
    GtkWidget *button_add = gtk_button_new_with_label("Ajouter");
    g_signal_connect(button_add, "clicked", G_CALLBACK(on_go_add), state);
    gtk_widget_set_hexpand(button_add, TRUE);
    GtkWidget *button_lock = gtk_button_new_with_label("Déconnexion");
    g_signal_connect(button_lock, "clicked", G_CALLBACK(on_lock), state);
    gtk_widget_set_hexpand(button_lock, TRUE);
    GtkWidget *button_new_MPW = gtk_button_new_with_label("Changer MDP");
    g_signal_connect(button_new_MPW, "clicked", G_CALLBACK(on_click_passwd), state);
    gtk_widget_set_hexpand(button_new_MPW, TRUE);
    
    //Création du conteneur des entrées
    GtkWidget *defilable_entries = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(defilable_entries, TRUE);

    //Création de la liste
    GtkWidget *list_entries = gtk_list_box_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(defilable_entries), list_entries);

    //Filtrage de la liste
    gtk_list_box_set_filter_func(GTK_LIST_BOX(list_entries), filter_entries, state, NULL);

    //Rangement des widgets dans state
    state->list = list_entries;
    state->searchbar = searchbar;
   
    //Ajout des boutons et de la zone défilable dans la box
    gtk_box_append(GTK_BOX(box_buttons), button_add);
    gtk_box_append(GTK_BOX(box_buttons), button_lock);
    gtk_box_append(GTK_BOX(box_buttons), button_new_MPW);
    gtk_box_append(GTK_BOX(box_main), box_buttons);
    gtk_box_append(GTK_BOX(box_main), searchbar);
    gtk_box_append(GTK_BOX(box_main), defilable_entries);

    //Marges
    gtk_widget_set_margin_top(box_main, 20);
    gtk_widget_set_margin_bottom(box_main, 20);
    gtk_widget_set_margin_start(box_main, 20);
    gtk_widget_set_margin_end(box_main, 20);

    return box_main;
}