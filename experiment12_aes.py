# ============================================================
# EXPERIMENT NO. 12
# SECURITY ANALYSIS OF AES BLOCK CIPHER MODES: ECB vs CBC
# ============================================================

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# ============================================================
# FUNCTION: AES-ECB ENCRYPTION
# ============================================================

def aes_ecb_encrypt(plaintext, key):
    """
    Encrypt plaintext using AES-128 in ECB mode.
    """

    cipher = AES.new(key, AES.MODE_ECB)

    # Convert plaintext to bytes and apply PKCS#7 padding
    padded_data = pad(
        plaintext.encode("utf-8"),
        AES.block_size
    )

    # Encrypt the padded plaintext
    ciphertext = cipher.encrypt(padded_data)

    return ciphertext


# ============================================================
# FUNCTION: AES-ECB DECRYPTION
# ============================================================

def aes_ecb_decrypt(ciphertext, key):
    """
    Decrypt AES-ECB ciphertext.
    """

    cipher = AES.new(key, AES.MODE_ECB)

    # Decrypt ciphertext
    decrypted_data = cipher.decrypt(ciphertext)

    # Remove PKCS#7 padding
    plaintext = unpad(
        decrypted_data,
        AES.block_size
    )

    return plaintext.decode("utf-8")


# ============================================================
# FUNCTION: AES-CBC ENCRYPTION
# ============================================================

def aes_cbc_encrypt(plaintext, key):
    """
    Encrypt plaintext using AES-128 in CBC mode.
    """

    # Generate a random 16-byte IV
    iv = get_random_bytes(AES.block_size)

    # Create AES cipher in CBC mode
    cipher = AES.new(
        key,
        AES.MODE_CBC,
        iv
    )

    # Convert plaintext to bytes and apply PKCS#7 padding
    padded_data = pad(
        plaintext.encode("utf-8"),
        AES.block_size
    )

    # Encrypt the padded plaintext
    ciphertext = cipher.encrypt(padded_data)

    return iv, ciphertext


# ============================================================
# FUNCTION: AES-CBC DECRYPTION
# ============================================================

def aes_cbc_decrypt(iv, ciphertext, key):
    """
    Decrypt AES-CBC ciphertext.
    """

    # Create AES cipher using the same key and IV
    cipher = AES.new(
        key,
        AES.MODE_CBC,
        iv
    )

    # Decrypt ciphertext
    decrypted_data = cipher.decrypt(ciphertext)

    # Remove PKCS#7 padding
    plaintext = unpad(
        decrypted_data,
        AES.block_size
    )

    return plaintext.decode("utf-8")


# ============================================================
# FUNCTION: DISPLAY CIPHERTEXT BLOCKS
# ============================================================

def display_blocks(ciphertext):
    """
    Divide ciphertext into 16-byte AES blocks
    and display each block in hexadecimal.
    """

    blocks = []

    for i in range(0, len(ciphertext), AES.block_size):

        block = ciphertext[
            i:i + AES.block_size
        ]

        blocks.append(block)

        print(
            f"Block {i // AES.block_size + 1}: "
            f"{block.hex()}"
        )

    return blocks


# ============================================================
# FUNCTION: ANALYZE BLOCKS
# ============================================================

def analyze_blocks(blocks, mode):
    """
    Analyze repeated ciphertext blocks.
    """

    total_blocks = len(blocks)
    unique_blocks = len(set(blocks))
    repeated_blocks = total_blocks - unique_blocks

    print(f"\n{mode} Block Analysis")
    print("-" * 50)
    print(f"Total blocks  : {total_blocks}")
    print(f"Unique blocks : {unique_blocks}")
    print(f"Repeated blocks: {repeated_blocks}")

    if repeated_blocks > 0:
        print(
            "Observation: Repeated ciphertext blocks are present."
        )
    else:
        print(
            "Observation: No repeated ciphertext blocks are present."
        )


# ============================================================
# MAIN PROGRAM
# ============================================================

print("=" * 70)
print("       EXPERIMENT NO. 12")
print("       SECURITY ANALYSIS OF AES")
print("       ECB vs CBC MODES")
print("=" * 70)


# ============================================================
# AES-128 KEY
# ============================================================

# AES-128 requires a 16-byte key
key = b"0123456789ABCDEF"

print("\nAES Key:")
print(key.decode())

print("\nKey Size:")
print(f"{len(key) * 8} bits")


# ============================================================
# PLAINTEXT
# ============================================================

# Repeated information is deliberately used
# to demonstrate the pattern leakage of ECB.

plaintext = (
    "TEMP=30C;TEMP=30C;TEMP=30C;"
    "TEMP=30C;TEMP=30C;TEMP=30C;"
)

print("\nOriginal Plaintext:")
print(plaintext)

print("\nPlaintext Length:")
print(f"{len(plaintext)} bytes")


# ============================================================
# AES-ECB ENCRYPTION
# ============================================================

print("\n")
print("=" * 70)
print("                    AES-ECB")
print("=" * 70)

ecb_ciphertext = aes_ecb_encrypt(
    plaintext,
    key
)

print("\nECB Ciphertext:")
print(ecb_ciphertext.hex())


# ============================================================
# ECB CIPHERTEXT BLOCKS
# ============================================================

print("\nECB Ciphertext Blocks:")
ecb_blocks = display_blocks(
    ecb_ciphertext
)


# ============================================================
# ECB BLOCK ANALYSIS
# ============================================================

analyze_blocks(
    ecb_blocks,
    "ECB"
)


# ============================================================
# ECB DECRYPTION
# ============================================================

ecb_decrypted = aes_ecb_decrypt(
    ecb_ciphertext,
    key
)

print("\nECB Decrypted Plaintext:")
print(ecb_decrypted)


# ============================================================
# ECB VERIFICATION
# ============================================================

if ecb_decrypted == plaintext:
    print("\nECB Decryption Verification: SUCCESS")
else:
    print("\nECB Decryption Verification: FAILED")


# ============================================================
# AES-CBC ENCRYPTION
# ============================================================

print("\n")
print("=" * 70)
print("                    AES-CBC")
print("=" * 70)

cbc_iv, cbc_ciphertext = aes_cbc_encrypt(
    plaintext,
    key
)


# ============================================================
# CBC IV
# ============================================================

print("\nCBC Initialization Vector (IV):")
print(cbc_iv.hex())

print(f"IV Length: {len(cbc_iv)} bytes")


# ============================================================
# CBC CIPHERTEXT
# ============================================================

print("\nCBC Ciphertext:")
print(cbc_ciphertext.hex())


# ============================================================
# CBC CIPHERTEXT BLOCKS
# ============================================================

print("\nCBC Ciphertext Blocks:")

cbc_blocks = display_blocks(
    cbc_ciphertext
)


# ============================================================
# CBC BLOCK ANALYSIS
# ============================================================

analyze_blocks(
    cbc_blocks,
    "CBC"
)


# ============================================================
# CBC DECRYPTION
# ============================================================

cbc_decrypted = aes_cbc_decrypt(
    cbc_iv,
    cbc_ciphertext,
    key
)

print("\nCBC Decrypted Plaintext:")
print(cbc_decrypted)


# ============================================================
# CBC VERIFICATION
# ============================================================

if cbc_decrypted == plaintext:
    print("\nCBC Decryption Verification: SUCCESS")
else:
    print("\nCBC Decryption Verification: FAILED")


# ============================================================
# SECURITY COMPARISON
# ============================================================

print("\n")
print("=" * 70)
print("                 SECURITY ANALYSIS")
print("=" * 70)

print("\nECB Mode:")
print("- Each plaintext block is encrypted independently.")
print("- Identical plaintext blocks produce identical ciphertext blocks.")
print("- Repeated patterns can therefore become visible.")
print("- ECB does not use an IV.")
print("- ECB is generally unsuitable for structured or repetitive data.")

print("\nCBC Mode:")
print("- Each plaintext block is XORed with the previous ciphertext block.")
print("- The first block uses a random Initialization Vector (IV).")
print("- Identical plaintext blocks generally produce different ciphertext blocks.")
print("- Chaining helps hide repeated plaintext patterns.")
print("- The IV is not secret, but it must be unpredictable/unique as required by the scheme.")


# ============================================================
# FINAL COMPARISON
# ============================================================

print("\n")
print("=" * 70)
print("                 ECB vs CBC COMPARISON")
print("=" * 70)

print(
    f"\nECB Total Blocks    : {len(ecb_blocks)}"
)

print(
    f"ECB Unique Blocks   : {len(set(ecb_blocks))}"
)

print(
    f"CBC Total Blocks    : {len(cbc_blocks)}"
)

print(
    f"CBC Unique Blocks   : {len(set(cbc_blocks))}"
)


if len(set(ecb_blocks)) < len(ecb_blocks):
    print("\nECB Result:")
    print("Repeated ciphertext blocks were detected.")
    print("This demonstrates pattern leakage in ECB mode.")


if len(set(cbc_blocks)) == len(cbc_blocks):
    print("\nCBC Result:")
    print("All ciphertext blocks are different in this run.")
    print("The repeated plaintext pattern is not directly visible.")


# ============================================================
# FINAL CONCLUSION
# ============================================================

print("\n")
print("=" * 70)
print("                       CONCLUSION")
print("=" * 70)

print("""
AES successfully encrypted and decrypted the plaintext using
both ECB and CBC modes.

ECB encrypts each block independently. Therefore, identical
plaintext blocks can produce identical ciphertext blocks,
which may reveal patterns in the original plaintext.

CBC uses chaining and a random Initialization Vector (IV).
Consequently, repeated plaintext blocks generally do not result
in repeated ciphertext blocks.

The experiment demonstrates that AES itself is a strong block
cipher, but the security of a cryptographic system also depends
on the mode of operation selected.

Hence, CBC provides better protection against direct pattern
leakage than ECB for this type of repeated data.
""")

print("=" * 70)
print("              EXPERIMENT COMPLETED")
print("=" * 70)
