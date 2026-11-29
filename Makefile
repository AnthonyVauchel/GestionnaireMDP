CFLAGS = -Wall -Wextra -Werror -Iinclude
CC = gcc 
LDLIBS = -lsodium
NAME = gestionnaireMDP
SRC = src/main.c src/input.c src/crypto.c src/vault.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) *.txt

re: fclean all