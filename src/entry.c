#include "GestionnaireMDP.h"

error_code create_vault(Vault *vault){
    //Allocation de la mémoire pour x entrées
    vault->entries = calloc(BASIC_VAULT_CAPACITY, sizeof(Entry));
    if (!vault->entries){
        return ERR_NO_MEMORY;
    }

    //Initialisation de la capacité actuelle et du nb d'entrées
    vault->current_capacity = BASIC_VAULT_CAPACITY;
    vault->entry_count = 0;
    return OK;
}

void free_vault(Vault *vault){
    //On libère toutes les entrées et on met le reste à 0
    if (vault->entries != NULL){
        sodium_memzero(vault->entries, vault->current_capacity * sizeof(Entry));
        free(vault->entries);
        vault->entries = NULL;
        vault->entry_count = 0;
        vault->current_capacity = 0;
    }
}

error_code add_entry_vault(Vault *vault, const Entry *entry_to_add){
    //Si entries vide (après vault_free par ex) on remet à la capacité min
    if (vault->current_capacity == 0){
        vault->entries = calloc(BASIC_VAULT_CAPACITY, sizeof(Entry));
        if (!vault->entries){
            return ERR_NO_MEMORY;
        }
        vault->current_capacity = BASIC_VAULT_CAPACITY;
    }

    //Si le nombre d'entry est au maximum on double la capacité
    if (vault->current_capacity == vault->entry_count){
        Entry *new = calloc(vault->current_capacity*2, sizeof(Entry));
        if (!new){
            return ERR_NO_MEMORY;
        }
        //On remplace l'ancien tableau d'entries par le nv
        memcpy(new, vault->entries, sizeof(Entry)*vault->current_capacity);
        sodium_memzero(vault->entries, vault->current_capacity * sizeof(Entry));
        free(vault->entries);
        vault->entries = new;
        vault->current_capacity *= 2;
    }

    //Ajout de la nouvelle entry dans entries
    vault->entries[vault->entry_count] = *entry_to_add;
    vault->entry_count++;
    return OK;
}

error_code serialize_vault(const Vault *vault, unsigned char **out_buffer, size_t *out_size){
    //Allocation de la mémoire nécessaire
    size_t size = sizeof(size_t) + (vault->entry_count * sizeof(Entry));
    unsigned char *result = malloc(size);
    if (!result){
        return ERR_NO_MEMORY;
    }

    //Écriture des octets de données
    memcpy(result, &vault->entry_count, sizeof(size_t));
    if (vault->entry_count > 0){
        memcpy(result + sizeof(size_t), vault->entries, vault->entry_count * sizeof(Entry));
    }

    *out_buffer = result;
    *out_size = size;
    return OK;
}

error_code deserialize_vault(Vault *vault, const unsigned char *buffer, size_t buffer_size){
    error_code code;

    if (buffer_size < sizeof(size_t)){
        return ERR_CORR;
    }
    size_t entry_count;
    memcpy(&entry_count, buffer, sizeof(size_t));

    if (buffer_size != sizeof(size_t) + (entry_count * sizeof(Entry))){
        return ERR_CORR;
    }

    //On crée le coffre résultant et on ajoute toutes les Entrys
    code = create_vault(vault);
    if (code != OK){
        return code;
    }
    for (size_t i = 0; i < entry_count; i++){
        Entry tmp;
        memcpy(&tmp, buffer + sizeof(size_t) + (i * sizeof(Entry)), sizeof(Entry));
        code = add_entry_vault(vault, &tmp);
        if (code != OK){
            free_vault(vault);
            sodium_memzero(&tmp, sizeof(Entry));
            return code;
        }
        sodium_memzero(&tmp, sizeof(Entry));
    }

    return OK;
}

error_code remove_entry(Vault *vault, size_t index){
    if (index >= vault->entry_count){
        return ERR_INVALID_CHOICE;
    }

    //On copie la partie droite après l'élément à retirer vers la gauche
    memmove(&vault->entries[index], &vault->entries[index+1], (vault->entry_count - index - 1) * sizeof(Entry));
    vault->entry_count--;

    //On supprime l'élément en doublon à la fin
    sodium_memzero(&vault->entries[vault->entry_count], sizeof(Entry));
    return OK;
}