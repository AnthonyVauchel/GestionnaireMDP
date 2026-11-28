CFLAGS = -Wall -Wextra -Werror
CC = gcc 
LDLIBS = -lsodium
NAME = gestionnaireMDP
SRC = src/main.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME)

re: fclean all