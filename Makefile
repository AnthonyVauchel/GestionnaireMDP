CFLAGS = -Wall -Wextra -Werror -Iinclude
CC = gcc 
LDLIBS = -lsodium
NAME = gestionnaireMDP
SRC = src/main.c src/make_key.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) *.txt

re: fclean all