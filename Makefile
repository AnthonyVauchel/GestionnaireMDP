CFLAGS = -Wall -Wextra -Werror -Iinclude
GTK_CFLAGS = $(shell pkg-config --cflags gtk4)
CC = gcc 
LDLIBS = -lsodium
GTK_LIBS = $(shell pkg-config --libs gtk4)
NAME = GMDP
GUI_NAME = GMDP-gui
CORE_SRC = src/crypto.c src/vault.c src/entry.c src/errors.c
SRC = src/main.c src/ui.c $(CORE_SRC)
OBJ = $(SRC:.c=.o)
 
all: $(NAME) $(GUI_NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(GUI_NAME): src/gui.c $(CORE_SRC)
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -o $@ src/gui.c $(CORE_SRC) $(LDLIBS) $(GTK_LIBS)

gui: $(GUI_NAME)
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) $(GUI_NAME)

re: fclean all