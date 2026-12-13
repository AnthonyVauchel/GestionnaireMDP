FR : PROJET CODÉ PAR VAUCHEL ANTHONY

PROJET PERSONNEL

L'objectif de ce projet est de programmer mon propre gestionnaire de mots de passe, en C avec la bibliothèque de cryptographie libsodium. Il s'utilise de deux façons :
-En ligne de commande (GMDP)
-Avec une interface graphique en GTK 4 (GMDP-gui)
Les deux versions utilisent le même coeur et le même fichier coffre-fort.

Prérequis pour pouvoir lancer le projet : 
-Linux (ou WSL sous Windows) 
-gcc et make
-libsodium
-GTK 4
-pkg-config

Utilisation du Makefile :
-make : compile la version terminal et la version graphique
-make gui : compile la version graphique
-make clean : supprime les fichiers objets
-make fclean : supprime les fichiers objets et les binaires
-make re : recompile tout

Installation : 
sudo apt install build-essential libsodium-dev libgtk-4-dev pkg-config
git clone git@github.com:AnthonyVauchel/GestionnaireMDP.git
cd GestionnaireMDP
make

Utilisation : 
POUR LA VERSION TERMINAL :
./GMDP init : initialiser le coffre-fort et choisir le mot de passe maître
./GMDP open : afficher le contenu non sensible du coffre-fort
./GMDP add : ajouter une entrée
./GMDP get : afficher le mot de passe d'une entrée choisie
./GMDP edit : modifier une entrée choisie
./GMDP delete : supprimer une entrée du coffre-fort
./GMDP passwd : modifier le mot de passe maître

POUR LA VERSION GUI :
./GMDP-gui

Le coffre-fort est enregistré dans ~/.gmdp/coffre.gmdp

Organisation du projet :

GestionnaireMDP/
├── include/
│   ├── GestionnaireMDP.h : constantes, structures, codes d'erreur et prototypes du coeur
│   └── gui.h : état partagé de l'interface graphique et prototypes des écrans
├── src/
│   ├── main.c : version terminal : lecture de l'action et enchaînement des étapes
│   ├── ui.c : version terminal : saisies et affichages
│   ├── errors.c : messages associés à chaque code d'erreur
│   ├── vault.c : fichier du coffre : emplacement, création, ouverture, sauvegarde
│   ├── entry.c : entrées en mémoire : ajout, suppression, sérialisation
│   ├── crypto.c : dérivation de clé, chiffrement, déchiffrement, génération de mots de passe
│   └── gui/
│       ├── gui_app.c : fenêtre principale et lancement de l'application
│       ├── gui_create.c : écran de création du coffre
│       ├── gui_unlock.c : écran de déverrouillage
│       ├── gui_list.c : écran principal : liste, recherche, copie, suppression, déconnexion
│       ├── gui_add.c : écran d'ajout et de modification d'une entrée
│       └── gui_passwd.c : écran de changement du mot de passe maître
└── Makefile

Au sujet de la sécurité : 
-La clé de chiffrement est dérivée du mot de passe maître avec Argon2id et un sel aléatoire 
-Le contenu du coffre est chiffré avec XSalsa20-Poly1305
-Un nouveau nonce aléatoire est utilisé à chaque sauvegarde
-La sauvegarde est atomique
-Les mots de passe générés sont tirés avec le générateur aléatoire de libsodium
-Les mots de passe sont saisis sans être affichés
-Les données sensibles sont effacées de la mémoire après utilisation en utilisant sodium_memzero
-Le fichier est vérifié avant d'être utilisé
-Le code a été vérifié avec Valgrind et AddressSanitizer

Format du fichier coffre-fort : [signature "GMDP" (4 octets) | sel (16 octets) | nonce (24 octets) | contenu chiffré]

La limite actuelle du projet est que le coffre-fort est local : il n'y a pas de synchronisation entre plusieurs appareils et ça n'est pas prévu qu'il y en ait (pour le moment).

Historique des versions : 
-v1.0 : version terminal complète
-v2.0 : version interface graphique utilisable sans l'aide de la version terminal
-v2.1 : version interface graphique terminée

Ce projet m'a permis de découvrir la cryptographie appliquée, de renforcer ma connaissance sur la gestion de la mémoire en C et d'apprendre à mieux organiser un projet en séparant plusieurs parties. De plus, j'ai découvert Valgrind et la programmation par événements grâce à GTK4. J'ai également profité de ce projet pour un peu plus découvrir le fonctionnement de Git.

Ressources : 
https://libsodium.gitbook.io/doc
https://docs.gtk.org/gtk4/
https://www.rfc-editor.org/info/rfc9106/
https://bitwarden.com/help/bitwarden-security-white-paper/
https://cr.yp.to/highspeed/naclcrypto-20090310.pdf

EN : PROJECT CODED BY VAUCHEL ANTHONY

PERSONAL PROJECT

The goal of this project is to build my own password manager in C, using the libsodium cryptography library. It can be used in two ways:
-From the command line (GMDP)
-With a graphical interface built with GTK 4 (GMDP-gui)
Both versions share the same core and the same vault file.

Requirements to run the project:
-Linux (or WSL on Windows)
-gcc and make
-libsodium
-GTK 4
-pkg-config

Makefile usage:
-make: builds the terminal version and the graphical version
-make gui: builds the graphical version
-make clean: removes the object files
-make fclean: removes the object files and the binaries
-make re: rebuilds everything

Installation:
sudo apt install build-essential libsodium-dev libgtk-4-dev pkg-config
git clone git@github.com:AnthonyVauchel/GestionnaireMDP.git
cd GestionnaireMDP
make

Usage:
TERMINAL VERSION:
./GMDP init: initialize the vault and choose the master password
./GMDP open: display the non-sensitive content of the vault
./GMDP add: add an entry
./GMDP get: display the password of a chosen entry
./GMDP edit: edit a chosen entry
./GMDP delete: delete an entry from the vault
./GMDP passwd: change the master password

GUI VERSION:
./GMDP-gui

The vault is stored in ~/.gmdp/coffre.gmdp

Project structure:

GestionnaireMDP/
├── include/
│   ├── GestionnaireMDP.h: constants, structures, error codes and core prototypes
│   └── gui.h: shared state of the graphical interface and screen prototypes
├── src/
│   ├── main.c: terminal version: reads the action and runs each step
│   ├── ui.c: terminal version: input and display
│   ├── errors.c: message for each error code
│   ├── vault.c: vault file: location, creation, opening, saving
│   ├── entry.c: entries in memory: adding, removing, serialization
│   ├── crypto.c: key derivation, encryption, decryption, password generation
│   └── gui/
│       ├── gui_app.c: main window and application startup
│       ├── gui_create.c: vault creation screen
│       ├── gui_unlock.c: unlock screen
│       ├── gui_list.c: main screen: list, search, copy, delete, log out
│       ├── gui_add.c: add / edit entry screen
│       └── gui_passwd.c: master password change screen
└── Makefile

About security:
-The encryption key is derived from the master password with Argon2id and a random salt
-The vault content is encrypted with XSalsa20-Poly1305
-A new random nonce is used for every save
-Saving is atomic
-Generated passwords use libsodium's random number generator
-Passwords are typed without being displayed
-Sensitive data is wiped from memory after use with sodium_memzero
-The file is checked before being used
-The code was checked with Valgrind and AddressSanitizer

Vault file format: ["GMDP" signature (4 bytes) | salt (16 bytes) | nonce (24 bytes) | encrypted content]

The current limitation of the project is that the vault is local: there is no synchronization between devices, and none is planned (for now). A graphical interface is planned.

Version history:
-v1.0: complete terminal version
-v2.0: graphical version usable without the terminal version
-v2.1: graphical version completed

This project allowed me to discover applied cryptography, to strengthen my knowledge of memory management in C, and to learn how to better organize a project by separating it into several parts. I also discovered Valgrind and event-driven programming with GTK 4. I also used this project as an opportunity to learn more about how Git works.

Resources:
https://libsodium.gitbook.io/doc
https://docs.gtk.org/gtk4/
https://www.rfc-editor.org/info/rfc9106/
https://bitwarden.com/help/bitwarden-security-white-paper/
https://cr.yp.to/highspeed/naclcrypto-20090310.pdf