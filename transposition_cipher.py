import numpy as np

def row_transposition_encrypt(plaintext, key):
    
    n = len(key)
    plaintext = plaintext.replace(' ', '')
    while len(plaintext) % n != 0:
        plaintext += 'Z'
        
    matrix = np.array([list(plaintext[i:i + n]) for i in range(0, len(plaintext), n)])
    ciphertext = ''
    for k in key:
        col_idx = k - 1
        ciphertext += ''.join(matrix[:, col_idx])
        
    return ciphertext

def row_transposition_decrypt(ciphertext, key):
    n = len(key)
    rows = len(ciphertext) // n
    matrix = np.empty((rows, n), dtype=str)
    index = 0
    for k in key:
        col = k - 1 
        for r in range(rows):
            matrix[r, col] = ciphertext[index]
            index += 1
            
    plaintext = ''.join(''.join(row) for row in matrix)
    plaintext = plaintext.rstrip('Z')
    return plaintext


def column_transposition_encrypt(plaintext, key):
    n = len(key)
    plaintext = plaintext.replace(' ', '')
    
    while len(plaintext) % n != 0:
        plaintext += 'Z'
    
    rows = len(plaintext) // n
    matrix = np.array([list(plaintext[i * n:(i + 1) * n]) for i in range(rows)])
    
    ciphertext = ''
    for k in key:
        col = k - 1
        ciphertext += ''.join(matrix[:, col])
    
    return ciphertext

def column_transposition_decrypt(ciphertext, key):
    n = len(key)
    rows = len(ciphertext) // n
    matrix = np.empty((rows, n), dtype=str)
    index = 0
    for k in key:
        col = k - 1
        for r in range(rows):
            matrix[r, col] = ciphertext[index]
            index += 1
    
    plaintext = ''.join(matrix.flatten())
    
    plaintext = plaintext.rstrip('Z')
    return plaintext

while True:
    print("Menu:")
    print("1. Row Transposition Cipher")
    print("2. Column Transposition Cipher")
    print("3. Exit")
    choice = int(input("Enter your choice: "))
    
    if choice == 1:
        print("1. Encrypt")
        print("2. Decrypt")
        sub_choice = int(input("Enter your choice: "))
        if sub_choice == 1:
            plaintext = input("Enter the plaintext: ")
            key = list(map(int, input("Enter the key: ").split()))
            ciphertext = row_transposition_encrypt(plaintext, key)
            print("Encrypted:", ciphertext)
        elif sub_choice == 2:
            ciphertext = input("Enter the ciphertext: ")
            key = list(map(int, input("Enter the key: ").split()))
            decrypted_text = row_transposition_decrypt(ciphertext, key)
            print("Decrypted:", decrypted_text)
    
    elif choice == 2:
        print("1. Encrypt")
        print("2. Decrypt")
        sub_choice = int(input("Enter your choice: "))
        if sub_choice == 1:
            plaintext = input("Enter the plaintext: ")
            key = list(map(int, input("Enter the key: ").split()))
            ciphertext = column_transposition_encrypt(plaintext, key)
            print("Encrypted:", ciphertext)
        elif sub_choice == 2:
            ciphertext = input("Enter the ciphertext: ")
            key = list(map(int, input("Enter the key: ").split()))
            decrypted_text = column_transposition_decrypt(ciphertext, key)
            print("Decrypted:", decrypted_text)
    
    elif choice == 3:
        break
    else:
        print("Invalid choice, please try again.")

