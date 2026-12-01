CFLAGS = -Wall -Wextra -Werror -Iinclude
CC = gcc 
LDLIBS = -lsodium
NAME = gestionnaireMDP
NAME_TEST = test_runner
SRC = src/main.c src/ui.c src/crypto.c src/vault.c src/entry.c
TEST = tests/test_all.c
OBJ = $(SRC:.c=.o)
 
all: $(NAME) $(NAME_TEST)
 
$(NAME): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test_runner :
	$(CC) $(CFLAGS) -o test_runner $(TEST) $(filter-out src/main.c,$(SRC)) $(LDLIBS)
	./test_runner
 
clean:
	rm -f $(OBJ)

fclean: clean
	rm -f $(NAME) $(NAME_TEST) *.gmdp

re: fclean all