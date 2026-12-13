CFLAGS = -Wall -Wextra -Werror -Iinclude
GTK_CFLAGS = $(shell pkg-config --cflags gtk4)
CC = gcc 
LDLIBS = -lsodium
GTK_LIBS = $(shell pkg-config --libs gtk4)
NAME = GMDP
GUI_NAME = GMDP-gui
CORE_SRC = src/crypto.c src/vault.c src/entry.c src/errors.c
SRC = src/main.c src/ui.c $(CORE_SRC)
GUI_SRC = src/gui/gui_app.c src/gui/gui_add.c src/gui/gui_list.c src/gui/gui_unlock.c src/gui/gui_create.c src/gui/gui_passwd.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME) $(GUI_NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(GUI_NAME): $(GUI_SRC) $(CORE_SRC)
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -o $@ $(GUI_SRC) $(CORE_SRC) $(LDLIBS) $(GTK_LIBS)

gui: $(GUI_NAME)
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) $(GUI_NAME)

re: fclean all