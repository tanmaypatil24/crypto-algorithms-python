# Digital Signature Algorithm (DSA)

from hashlib import sha256
from random import randint

# Function to generate public and private keys for DSA.
def generate_keys():

    # Prime modulus p and subgroup order q
    p = 467
    q = 233
    h = 2

    # Compute generator g
    g = pow(h, (p - 1) // q, p)

    # Private key x (random)
    x = randint(1, q - 1)

    # Public key y
    y = pow(g, x, p)

    return p, q, g, x, y

# Function to digitally sign a message using DSA. 
# Returns signature (r, s)
def sign_message(message, p, q, g, x):

    # Hash the message
    hash_value = int(sha256(message.encode()).hexdigest(), 16)
    k = randint(1, q - 1)  # Random per-message key

    r = pow(g, k, p) % q
    k_inv = pow(k, -1, q)
    s = (k_inv * (hash_value + x * r)) % q

    return r, s

# Function to verify a DSA signature. 
# Returns True if valid, Else False.
def verify_signature(message, r, s, p, q, g, y):
    
    if r <= 0 or r >= q or s <= 0 or s >= q:
        return False

    hash_value = int(sha256(message.encode()).hexdigest(), 16)

    w = pow(s, -1, q)
    u1 = (hash_value * w) % q
    u2 = (r * w) % q
    v = ((pow(g, u1, p) * pow(y, u2, p)) % p) % q

    return v == r

def display_menu():
    print("---------------------------------------------")
    print("Digital Signature Algorithm (DSA) Menu")
    print("---------------------------------------------")
    print("1. Generate Keys")
    print("2. Sign Message")
    print("3. Verify Signature")
    print("4. Exit")


def main():
    keys_generated = False
    signature = None
    message = ""

    while True:
        display_menu()
        choice = input("Enter your choice (1-4): ")

        if choice == '1':
            p, q, g, x, y = generate_keys()
            keys_generated = True
            print("\nKeys Generated Successfully.")
            print(f"Public Parameters: p={p}, q={q}, g={g}")
            print(f"\nPrivate Key (x): {x}")
            print(f"Public Key  (y): {y}")

        elif choice == '2':
            if not keys_generated:
                print("Please generate keys first.")
                continue

            message = input("Enter the message to sign: ")
            r, s = sign_message(message, p, q, g, x)
            signature = (r, s)
            print("\nMessage Signed Successfully.")
            print(f"Message: {message}")
            print(f"Signature (r, s): ({r}, {s})")

        elif choice == '3':
            if not keys_generated or not signature:
                print("No signature found. Please sign a message first.")
                continue

            r, s = signature
            valid = verify_signature(message, r, s, p, q, g, y)

            print("\nVerifying Signature...")
            print(f"Message: {message}")
            print(f"Signature: (r={r}, s={s})")

            if valid:
                print("Verification Successful: Signature is valid.")
            else:
                print("Verification Failed: Signature is invalid.")

        elif choice == '4':
            print("Exiting program.")
            break

        else:
            print("Invalid choice. Please try again.")


# Entry point of the program
if __name__ == "__main__":
    main()
