import itertools
from Cryptodome.Hash import SHA256
from datetime import datetime, timedelta

charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890#$%^&*"
N = 3 # Fixed-length of passwords

# Create all possible combinations of the charset with length N
def generate_dictionary():
    print()
    print("Generating dictionary...")

    
    combos = []
    for combo in itertools.product(charset, repeat=N):
        combos.append("".join(combo))
    
    with open("dict-" + str(N), "w") as f:
        for word in combos:
            f.write(word + "\n")
    
    print("Done.")

# Save password, hash pairs to file for dictionary attack
def generate_potential_passwords():
    print()
    print("Creating potential passwords...")

    potential_passwords = []
#    with open("dict", "r") as f:
#        for word in f:
#            word = word.strip()
#
#            if len(word) > N: continue
#
#            char_options = [(char.lower(), char.upper()) for char in word]
#            combos = itertools.product(*char_options)
#            word_combos = ["".join(combo) for combo in combos]
#
#            for word_combo in word_combos:
#                #print(word_combo)
#
#                gap = N - len(word_combo)
#
#                if gap == 0:
#                    potential_passwords.append(word_combo)
#                    continue
#
#                for i in range(gap + 1):
#                    left_gap = i
#                    right_gap = gap - i
#
#                    with open("dict-" + str(gap), "r") as rand_word_file:
#                        for rand_word in rand_word_file:
#                            rand_word = rand_word.strip()
#                           potential_password = rand_word[:left_gap] + word_combo + rand_word[left_gap:]
#                            potential_passwords.append(potential_password)

    with open("dict-" + str(N), "r") as f:
        for word in f:
            potential_passwords.append(word.strip())

    with open("potential-passwords", "w") as f:
        for password in potential_passwords:
            hash = SHA256.new(password.encode()).hexdigest()
            f.write(password + "," + hash + "\n")
    
    print("Done.")

# Dictionary attack on unsalted passwords
# Should be fast because hashes are pre-generated
def unsalted_dictionary_attack():
    time_start = datetime.now()

    userhashes = []

    # Get the test users and hashes
    with open("part1_test.txt", "r") as f:
        for line in f:
            userhash = line.strip().split(",")
            userhash_pair = (userhash[0][1:], userhash[1][0:len(userhash[1]) - 1])

            #print(userhash_pair)

            userhashes.append(userhash_pair)

    # Try to crack the passwords for every user
    for hash in userhashes:
        print()
        print("Trying to crack user password: " + hash[0])

        # Check every potential password
        with open("potential-passwords", "r") as f:
            for potential_password in f:
                potential_password_pair = potential_password.strip().split(",")
                potential_password = potential_password_pair[0]
                potential_password_hash = potential_password_pair[1]

                #print(hash[1])
                #print(potential_password_hash)
                #print()

                if hash[1] != potential_password_hash: continue
                print("Cracked password: (" + hash[0] + ", " + potential_password + ")")
                break
    
    time_finish = datetime.now()
    time_delta = (time_finish - time_start) / timedelta(milliseconds=1)

    print()
    print("Attack duration: " + str(time_delta) + "ms")

# Dictionary attack on salted passwords
# Should be slowish because hashes cannot be pre-generated
def salted_dictionary_attack():
    time_start = datetime.now()

    userhashes = []

    # Get the test users, salts, and hashes
    with open("part2_test.txt", "r") as f:
        for line in f:
            userhash = line.strip().split(",")
            userhash_tuple = (userhash[0][1:], userhash[1], userhash[2][0:len(userhash[2]) - 1])

            #print(userhash_tuple)

            userhashes.append(userhash_tuple)

    # Try to crack the passwords for every user
    for hash in userhashes:
        print()
        print("Trying to crack user password: " + hash[0])

        salt = int(hash[1], 16)
        #print("Salt: " + str(salt))

        # Check every potential password
        with open("potential-passwords", "r") as f:
            for potential_password in f:
                #print("potential password: " + potential_password.strip())

                potential_password_pair = potential_password.strip().split(",")
                potential_password = potential_password_pair[0]
                #potential_password_hash = potential_password_pair[1]

                potential_password_hash = SHA256.new(potential_password.encode() + salt.to_bytes(length=4)).hexdigest()

                #print(hash[1])
                #print(potential_password_hash)
                #print()

                if hash[2] != potential_password_hash: continue
                print("Cracked password: (" + hash[0] + ", " + potential_password + ")")
                break
    
    time_finish = datetime.now()
    time_delta = (time_finish - time_start) / timedelta(milliseconds=1)

    print()
    print("Attack duration: " + str(time_delta) + "ms")

print("Dictionary Attack Assignment")
print("By Brandon Key")

while True:
    print()
    print("1) (Unsalted) Dictionary attack")
    print("2) (Salted) Dictionary attack")
    print("3) Set N (fixed-length of passwords)")
    print("9) Exit")

    option = input("->")

    if option == "1": # Unsalted dictionary attack
        unsalted_dictionary_attack()
    elif option == "2": # Salted dictionary attack
        salted_dictionary_attack()
    elif option == "3": # Set N
        print()
        print("Input an integer for N.")
        N = int(input("->"))
        print("N is now " + str(N))
        generate_dictionary()
        generate_potential_passwords()
    elif option == "9": # Exit
        break
    else:
        print()
        print("Invalid option.")