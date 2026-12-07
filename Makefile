CFLAGS = -Wall -Wextra -Werror -Iinclude
CC = gcc 
LDLIBS = -lsodium
NAME = GMDP
NAME_TEST = test_runner
SRC = src/main.c src/ui.c src/crypto.c src/vault.c src/entry.c src/errors.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_runner :
	$(CC) $(CFLAGS) -o
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME)

re: fclean all