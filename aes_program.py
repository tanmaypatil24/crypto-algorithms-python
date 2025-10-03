# --- AES round-wise implementation with both Encryption & Decryption (AES-128) ---

# Rijndael S-box
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Inverse S-Box
INV_SBOX = [0]*256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

# --- Core AES Functions ---


def sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = SBOX[state[r][c]]


def inv_sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = INV_SBOX[state[r][c]]


def shift_rows(state):
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]


def inv_shift_rows(state):
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]


def xtime(a):
    return ((a << 1) & 0xff) ^ (0x1b if a & 0x80 else 0)


def mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return res


def mix_columns(state):
    for c in range(4):
        a, b, d, e = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = mul(a, 2) ^ mul(b, 3) ^ d ^ e
        state[1][c] = a ^ mul(b, 2) ^ mul(d, 3) ^ e
        state[2][c] = a ^ b ^ mul(d, 2) ^ mul(e, 3)
        state[3][c] = mul(a, 3) ^ b ^ d ^ mul(e, 2)


def inv_mix_columns(state):
    for c in range(4):
        a, b, d, e = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = mul(a, 14) ^ mul(b, 11) ^ mul(d, 13) ^ mul(e, 9)
        state[1][c] = mul(a, 9) ^ mul(b, 14) ^ mul(d, 11) ^ mul(e, 13)
        state[2][c] = mul(a, 13) ^ mul(b, 9) ^ mul(d, 14) ^ mul(e, 11)
        state[3][c] = mul(a, 11) ^ mul(b, 13) ^ mul(d, 9) ^ mul(e, 14)


def add_round_key(state, round_key):
    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_key[r][c]

# --- Key Expansion (AES-128) ---


def key_expansion(key):
    Nk, Nb, Nr = 4, 4, 10
    w = [list(key[4*i:4*i+4]) for i in range(Nk)]

    def sub_word(word): return [SBOX[b] for b in word]
    def rot_word(word): return word[1:]+word[:1]

    for i in range(Nk, Nb*(Nr+1)):
        temp = w[i-1][:]
        if i % Nk == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[(i//Nk)-1]
        w.append([a ^ b for a, b in zip(w[i-Nk], temp)])

    round_keys = []
    for r in range(Nr+1):
        rk = [[0]*4 for _ in range(4)]
        for c in range(4):
            word = w[4*r+c]
            for r2 in range(4):
                rk[r2][c] = word[r2]
        round_keys.append(rk)
    return round_keys


def print_state(state, label):
    print(label)
    for row in state:
        print(" ".join(f"{x:02x}" for x in row))
    print()

# --- AES-128 Encryption with Round States ---


def aes128_encrypt_roundwise(plaintext, key):
    state = [[plaintext[r+4*c] for c in range(4)] for r in range(4)]
    round_keys = key_expansion(key)

    print_state(state, "Initial State")
    add_round_key(state, round_keys[0])
    print_state(state, "After AddRoundKey (Round 0)")

    for rnd in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
        print_state(state, f"After Round {rnd}")

    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])
    print_state(state, "After Final Round (10)")

    return [state[r][c] for c in range(4) for r in range(4)]

# --- AES-128 Decryption with Round States ---


def aes128_decrypt_roundwise(ciphertext, key):
    state = [[ciphertext[r+4*c] for c in range(4)] for r in range(4)]
    round_keys = key_expansion(key)

    print_state(state, "Ciphertext (Initial State)")
    add_round_key(state, round_keys[10])
    print_state(state, "After AddRoundKey (Round 10)")
    inv_shift_rows(state)
    inv_sub_bytes(state)
    print_state(state, "After InvShiftRows+InvSubBytes (Round 10)")

    for rnd in range(9, 0, -1):
        add_round_key(state, round_keys[rnd])
        print_state(state, f"After AddRoundKey (Round {rnd})")
        inv_mix_columns(state)
        print_state(state, f"After InvMixColumns (Round {rnd})")
        inv_shift_rows(state)
        inv_sub_bytes(state)
        print_state(state, f"After InvShiftRows+InvSubBytes (Round {rnd})")

    add_round_key(state, round_keys[0])
    print_state(state, "After Final AddRoundKey (Round 0)")

    return [state[r][c] for c in range(4) for r in range(4)]


# ----------- Demo -----------
pt = bytes.fromhex("00112233445566778899aabbccddeeff")
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

print("=== ENCRYPTION ===")
ct = aes128_encrypt_roundwise(pt, key)
print("Ciphertext:", "".join(f"{x:02x}" for x in ct))

print("\n=== DECRYPTION ===")
dec = aes128_decrypt_roundwise(ct, key)
print("Decrypted :", "".join(f"{x:02x}" for x in dec))
