import random

'''
Euclid's algorithm for determining the greatest common divisor (GCD).
This version uses iteration instead of recursion for efficiency.
'''
def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    print(f"   [gcd] Current GCD is {a}")
    return a


'''
Euclid's extended algorithm for finding the multiplicative inverse.
This is used to compute the private key (d).
'''
def multiplicative_inverse(e, phi):
    d = 0
    x1 = 0
    x2 = 1
    y1 = 1
    temp_phi = phi

    while e > 0:
        temp1 = temp_phi // e
        temp2 = temp_phi - temp1 * e
        temp_phi = e
        e = temp2

        x = x2 - temp1 * x1
        y = d - temp1 * y1

        x2 = x1
        x1 = x
        d = y1
        y1 = y

        print(f"   [multiplicative_inverse] e={e}, d={d}, y1={y1}")

    if temp_phi == 1:
        result = d + phi
        print(f"   [multiplicative_inverse] Multiplicative inverse is {result}")
        return result


'''
Tests to check if a number is prime.
Used to validate p and q.
'''
def is_prime(num):
    if num == 2:
        return True
    if num < 2 or num % 2 == 0:
        return False
    for n in range(3, int(num**0.5) + 2, 2):
        if num % n == 0:
            return False
    return True


'''
Generate a public/private key pair using RSA algorithm steps.
'''
def generate_key_pair(p, q):
    if not (is_prime(p) and is_prime(q)):
        raise ValueError('Both numbers must be prime.')
    elif p == q:
        raise ValueError('p and q cannot be equal')

    # n = p * q
    n = p * q
    print(" - n (p*q):", n)

    # Phi is the totient of n
    phi = (p-1) * (q-1)
    print(" - Totient (phi):", phi)

    # Choose a random e such that gcd(e, phi) = 1
    e = random.randrange(1, phi)
    g = gcd(e, phi)
    while g != 1:
        e = random.randrange(1, phi)
        g = gcd(e, phi)
    print(" - Selected e (public exponent):", e)

    # Compute d (private exponent)
    d = multiplicative_inverse(e, phi)

    # Public key = (e, n), Private key = (d, n)
    print(" - Generated keys successfully")
    return ((e, n), (d, n))


'''
Encrypts a plaintext message using the given key.
'''
def encrypt(pk, plaintext):
    key, n = pk
    print(f"   [encrypt] Using key={key}, n={n}")
    cipher = [pow(ord(char), key, n) for char in plaintext]
    print("   [encrypt] Step-wise encrypted values:", cipher)
    return cipher


'''
Decrypts a ciphertext message using the given key.
'''
def decrypt(pk, ciphertext):
    key, n = pk
    print(f"   [decrypt] Using key={key}, n={n}")
    aux = [str(pow(char, key, n)) for char in ciphertext]
    print("   [decrypt] Step-wise numeric values:", aux)
    plain = [chr(int(char2)) for char2 in aux]
    return ''.join(plain)


if __name__ == '__main__':
    '''
    Main driver code for RSA encryption/decryption.
    '''
    print("========== RSA Encryptor / Decrypter ==========")
    print(" ")

    # Input prime numbers
    p = int(input(" - Enter a prime number (17, 19, 23, etc): "))
    q = int(input(" - Enter another prime number (Not one you entered above): "))

    print(" - Generating your public / private key-pairs now . . .")

    # Generate public and private keys
    public, private = generate_key_pair(p, q)

    print(" - Your public key is ", public, " and your private key is ", private)

    # Input message
    message = input(" - Enter a message to encrypt with your public key: ")
    print(" - Original message is:", message)

    # Encrypt message
    encrypted_msg = encrypt(public, message)
    print(" - Your encrypted message is: ", ''.join(map(lambda x: str(x), encrypted_msg)))

    # Decrypt message
    print(" - Decrypting message with private key ", private, " . . .")
    print(" - Your message is: ", decrypt(private, encrypted_msg))

    print(" ")
    print("========== END ==========")
