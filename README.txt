FR : PROJET CODÉ PAR VAUCHEL ANTHONY

PROJET PERSONNEL

L'objectif de ce projet est de programmer mon propre gestionnaire de mots de passe en ligne de commande en C avec la bibliothèque de cryptographie libsodium.

Prérequis pour pouvoir lancer le projet : 
-Linux (ou WSL sous Windows) 
-gcc 
-libsodium

Installation : 
git clone git@github.com:AnthonyVauchel/GestionnaireMDP.git
cd GestionnaireMDP
make

Utilisation : 
./GMDP init : initialiser le coffre-fort et choisir le mot de passe maître
./GMDP open : afficher le contenu non sensible du coffre-fort
./GMDP add : ajouter une entrée
./GMDP get : afficher le mot de passe d'une entrée choisie
./GMDP edit : modifier une entrée choisie
./GMDP delete : supprimer une entrée du coffre-fort
./GMDP passwd : modifier le mot de passe maître

Le projet a été séparé en plusieurs parties : 
-main.c : lecture de l'action demandée et enchaînement des étapes de chaque commande 
-ui.c : tout ce qui concerne le terminal : saisies, affichages et messages d'erreur 
-vault.c : le fichier du coffre-fort : création, ouverture et sauvegarde 
-entry.c : les entrées en mémoire : ajout, suppression, sérialisation et désérialisation 
-crypto.c : dérivation de la clé, chiffrement, déchiffrement et génération de mots de passe 
-include/GestionnaireMDP.h : constantes, structures, codes d'erreur et prototypes

Au sujet de la sécurité : 
-La clé de chiffrement est dérivée du mot de passe maître avec Argon2id et un sel aléatoire 
-Le contenu du coffre est chiffré avec XSalsa20-Poly1305
-Un nouveau nonce aléatoire est utilisé à chaque sauvegarde
-La sauvegarde est atomique
-Les mots de passe sont saisis sans être affichés
-Les données sensibles sont effacées de la mémoire après utilisation
-Le fichier est vérifié avant d'être utilisé

Format du fichier coffre-fort : [signature "GMDP" (4 octets) | sel (16 octets) | nonce (24 octets) | contenu chiffré]

La limite actuelle du projet est que le coffre-fort est local : il n'y a pas de synchronisation entre plusieurs appareils et ça n'est pas prévu qu'il y en ait (pour le moment). Une interface graphique est prévue.

Ce projet m'a permis de découvrir la cryptographie appliquée, de renforcer ma connaissance sur la gestion de la mémoire en C et d'apprendre à mieux organiser un projet en séparant plusieurs parties.

EN : PROJECT CODED BY VAUCHEL ANTHONY

PERSONAL PROJECT

The objective of this project is to build my own command-line password manager in C using the libsodium cryptography library.

Requirements to run the project:
-Linux (or WSL on Windows)
-gcc
-libsodium

Installation:
git clone git@github.com:AnthonyVauchel/GestionnaireMDP.git
cd GestionnaireMDP
make

Usage:
./GMDP init: initialize the vault and choose the master password
./GMDP open: display the non-sensitive content of the vault
./GMDP add: add an entry
./GMDP get: display the password of a chosen entry
./GMDP edit: edit a chosen entry
./GMDP delete: delete an entry from the vault
./GMDP passwd: change the master password

The project was divided into several parts:
-main.c: reads the requested action and runs the steps of each command
-ui.c: everything related to the terminal: inputs, display and error messages
-vault.c: the vault file: creation, opening and saving
-entry.c: entries in memory: adding, removing, serialization and deserialization
-crypto.c: key derivation, encryption, decryption and password generation
-include/GestionnaireMDP.h: constants, structures, error codes and prototypes

About security:
-The encryption key is derived from the master password with Argon2id and a random salt
-The vault content is encrypted with XSalsa20-Poly1305
-A new random nonce is used for every save
-Saving is atomic
-Passwords are typed without being displayed
-Sensitive data is wiped from memory after use
-The file is checked before being used

Vault file format: ["GMDP" signature (4 bytes) | salt (16 bytes) | nonce (24 bytes) | encrypted content]

The current limitation of the project is that the vault is local: there is no synchronization between devices, and none is planned (for now). A graphical interface is planned.

This project allowed me to discover applied cryptography, to strengthen my knowledge of memory management in C, and to learn how to better organize a project by separating it into several parts.