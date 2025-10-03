import string;

all_letters= string.ascii_letters

#Additive Cipher
def additive_cipher(user_input, user_key):
    dict1 = {}
    
    for i in range(len(all_letters)):
        dict1[all_letters[i]] = all_letters[(i + int(user_key))%len(all_letters)]
    
    # loop to generate ciphertext 
    cipher_txt=[] 
    for char in user_input:
        if char in all_letters:
            temp = dict1[char]
            cipher_txt.append(temp)
        else:
            temp =char
            cipher_txt.append(temp)

    cipher_txt= "".join(cipher_txt)
    print("Encrypted Code: ",cipher_txt)
    
        
    dict2 = {}     
    for i in range(len(all_letters)):
        dict2[all_letters[i]] = all_letters[(i-int(user_key))%(len(all_letters))]
        
    # loop to recover plain text
    decrypt_txt = []

    for char in cipher_txt:
        if char in all_letters:
            temp = dict2[char]
            decrypt_txt.append(temp)
        else:
            temp = char
            decrypt_txt.append(temp)
            
    decrypt_txt = "".join(decrypt_txt)
    print("Decrypted Code :", decrypt_txt)

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def mod_inverse(user_key, m):
    gcd, x, y = extended_gcd(user_key, m)
    if gcd != 1:
        raise ValueError("No modular inverse exists")
    return x % m

def multi_cipher(user_input, user_key):
    dict1 = {}
    length = len(all_letters)

    for i in range(length):
        dict1[all_letters[i]] = all_letters[(i * int(user_key)) % length]
    
    # Generate ciphertext
    cipher_txt = [] 
    for char in user_input:
        if char in all_letters:
            cipher_txt.append(dict1[char])
        else:
            cipher_txt.append(char)

    cipher_txt = "".join(cipher_txt)
    print("Encrypted Code: ", cipher_txt)

    try:
        user_key_inv = mod_inverse(int(user_key), length)
    except ValueError:
        print("Error: No modular inverse exists for the provided key.")
        return
    
    dict2 = {}

    for i in range(length):
        dict2[all_letters[i]] = all_letters[(i * user_key_inv) % length]
        
    # Recover plaintext
    decrypt_txt = []
    for char in cipher_txt:
        if char in all_letters:
            decrypt_txt.append(dict2[char])
        else:
            decrypt_txt.append(char)
    
    decrypt_txt = "".join(decrypt_txt)
    print("Decrypted Code: ", decrypt_txt)
    
def mod_inverse(a, m):
    gcd, x, y = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError("No modular inverse exists")
    return x % m

def affine_cipher(user_input, a, b):
    m = len(all_letters)
    
    if extended_gcd(a, m)[0] != 1:
        print(f"Error: 'a' ({a}) and m ({m}) are not coprime. No modular inverse exists.")
        return
    
    dict1 = {}
    for i in range(m):
        dict1[all_letters[i]] = all_letters[(a * i + b) % m]
    
    # Generate ciphertext
    cipher_txt = [] 
    for char in user_input:
        if char in all_letters:
            cipher_txt.append(dict1[char])
        else:
            cipher_txt.append(char)
    
    cipher_txt = "".join(cipher_txt)
    print("Encrypted Code: ", cipher_txt)

    a_inv = mod_inverse(a, m)
    
    dict2 = {}
    for i in range(m):
        dict2[all_letters[i]] = all_letters[(a_inv * (i - b)) % m]
    
    # Recover plaintext
    decrypt_txt = []
    for char in cipher_txt:
        if char in all_letters:
            decrypt_txt.append(dict2[char])
        else:
            decrypt_txt.append(char)
    
    decrypt_txt = "".join(decrypt_txt)
    print("Decrypted Code: ", decrypt_txt)


#Print the choices
print("1.Additive Cipher");
print("2.Multiplicative Cipher");
print("3.Affine Cipher");
print("4.Exit");

#Take the input from the user
user_input = input("Enter a string: ");
user_choice = input("Select Your Method: ");
user_choice = int(user_choice)

if user_choice == 1:
    user_key = input("Enter a key: ");
    additive_cipher(user_input, user_key)
elif user_choice == 2:
    user_key = input("Enter a key: ");
    multi_cipher(user_input, user_key) 
elif user_choice == 3:
    user_a_key = input("Enter a key: ");
    user_b_key = input("Enter b key: ");
    affine_cipher(user_input, user_a_key, user_b_key)
else:
    exit();