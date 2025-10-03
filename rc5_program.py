import struct

# Helper functions
def ROTL(x, y, w=32):
    y = y % w
    return ((x << y) & (2**w - 1)) | (x >> (w - y))


def ROTR(x, y, w=32):
    y = y % w
    return (x >> y) | ((x << (w - y)) & (2**w - 1))


# RC5 Parameters
w = 32
r = 12
b = 16
P = 0xB7E15163
Q = 0x9E3779B9


# Key expansion
def RC5_key_expansion(key):
    u = w // 8
    c = max(1, len(key) // u)
    L = [0] * c
    for i in range(len(key)-1, -1, -1):
        L[i//u] = ((L[i//u] << 8) + key[i]) & 0xFFFFFFFF
        S = [0] * (2*(r+1))
        S[0] = P
    for i in range(1, 2*(r+1)):
        S[i] = (S[i-1] + Q) & 0xFFFFFFFF
        i = j = 0
        A = B = 0
    for k in range(3 * max(c, 2*(r+1))):
        A = S[i] = ROTL((S[i] + A + B) & 0xFFFFFFFF, 3)
        B = L[j] = ROTL((L[j] + A + B) & 0xFFFFFFFF, (A + B) % 32)
        i = (i + 1) % (2*(r+1))
        j = (j + 1) % c
    return S

# RC5 Encryption
def RC5_encrypt(plaintext, S):
    A, B = struct.unpack('<2I', plaintext)
    A = (A + S[0]) & 0xFFFFFFFF
    B = (B + S[1]) & 0xFFFFFFFF
    for i in range(1, r+1):
        A = (ROTL((A ^ B), B) + S[2*i]) & 0xFFFFFFFF
        B = (ROTL((B ^ A), A) + S[2*i + 1]) & 0xFFFFFFFF
    return struct.pack('<2I', A, B)

# RC5 Decryption
def RC5_decrypt(ciphertext, S):
    A, B = struct.unpack('<2I', ciphertext)
    for i in range(r, 0, -1):
        B = ROTR((B - S[2*i + 1]) & 0xFFFFFFFF, A) ^ A
        A = ROTR((A - S[2*i]) & 0xFFFFFFFF, B) ^ B
        B = (B - S[1]) & 0xFFFFFFFF
        A = (A - S[0]) & 0xFFFFFFFF
    return struct.pack('<2I', A, B)

# Menu-driven main program
def main():
    print("===== RC5 Symmetric Key Cryptography =====")
    print(f"Recommended key size: {b} bytes (16 characters)")

# Ask user to enter key
key_input = input("Enter key: ")
key = key_input.encode()
if len(key) != b:
    print(f"Key size is {len(key)} bytes, adjusting to {b} bytes...")

# Pad or truncate key to fit 16 bytes
key = (key + b'\x00'*b)[:b]
S = RC5_key_expansion(key)
while True:
    print("\nMenu:")
    print("1. Encrypt Message")
    print("2. Decrypt Message")
    print("3. Exit")
    choice = input("Enter choice (1/2/3): ")
if choice == "1":
    print("Note: Message should ideally be in multiples of 8 bytes (padding will be applied if needed).")
    plaintext_input = input("Enter plaintext to encrypt: ")
    plaintext = plaintext_input.encode()

    # Pad with null bytes
    while len(plaintext) % 8 != 0:
        plaintext += b'\x00'

        ciphertext = b''
        for i in range(0, len(plaintext), 8):
            block = plaintext[i:i+8]
            ciphertext += RC5_encrypt(block, S)
            print("Ciphertext (hex):", ciphertext.hex())
elif choice == "2":
    print("Enter ciphertext in hexadecimal format (must be multiple of 16 hex characters).")
    hex_input = input("Enter ciphertext: ")
    ciphertext = bytes.fromhex(hex_input)
    if len(ciphertext) % 8 != 0:
        print("Error: Ciphertext length is not multiple of 8 bytes.")
        continue
        decrypted = b''
    for i in range(0, len(ciphertext), 8):
        block = ciphertext[i:i+8]
        decrypted += RC5_decrypt(block, S)
    print("Decrypted text:", decrypted.rstrip(b'\x00').decode())
elif choice == "3":
    print("Exiting program...")
    break
else:
    print("Invalid choice! Please try again.")

if __name__ == "__main__":
    main()
