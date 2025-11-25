# Mutual-auth example (single-run simulation)
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
import os

# Helpers for AES-GCM
def aes_gcm_encrypt(key, plaintext, aad=b""):
    iv = os.urandom(12)  # 96-bit is recommended for GCM
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    enc = cipher.encryptor()
    if aad:
        enc.authenticate_additional_data(aad)
    ct = enc.update(plaintext) + enc.finalize()
    return iv, ct, enc.tag

def aes_gcm_decrypt(key, iv, ct, tag, aad=b""):
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
    dec = cipher.decryptor()
    if aad:
        dec.authenticate_additional_data(aad)
    pt = dec.update(ct) + dec.finalize()
    return pt

# Generate RSA keypairs for A and B
def gen_rsa():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    return priv, priv.public_key()

A_priv, A_pub = gen_rsa()
B_priv, B_pub = gen_rsa()

# ---------- PROTOCOL ----------
# Step 1: B -> A : Nb
Nb = os.urandom(16)

# Step 2: A creates Na and Ks, encrypts message under Ks, encrypts Ks with B_pub
Na = os.urandom(16)
Ks = os.urandom(32)  # 256-bit

user_message = b"Top secret from A to B"

# Encrypt message with AES-GCM under Ks
iv_msg, cipher_msg, tag_msg = aes_gcm_encrypt(Ks, user_message, aad=b"A->B")

# Encrypt Ks with B's RSA public key (OAEP)
enc_Ks = B_pub.encrypt(
    Ks,
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
)

# A signs: sign_input = Nb || Na || H(Ks)  (we'll directly sign the concatenation)
# To avoid signing raw key bytes long term, some protocols sign a hash of Ks
digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
digest.update(Ks)
hKs = digest.finalize()

to_sign_by_A = Nb + Na + hKs  # you can also include identities (b"A", b"B") or textual context
sig_A = A_priv.sign(
    to_sign_by_A,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256()
)

# A -> B: sends enc_Ks, iv_msg, cipher_msg, tag_msg, Na, sig_A
# -------- On B side -------------
# B decrypts Ks
recv_Ks = B_priv.decrypt(
    enc_Ks,
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
)

# B verifies A's signature
# Recompute hKs from recv_Ks
digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
digest.update(recv_Ks)
hKs_recv = digest.finalize()

try:
    A_pub.verify(
        sig_A,
        Nb + Na + hKs_recv,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    print("B: signature from A is valid -> A authenticated to B")
except Exception as e:
    raise SystemExit("B: signature verification failed: " + str(e))

# B now decrypts AES-GCM message using recv_Ks
plaintext = aes_gcm_decrypt(recv_Ks, iv_msg, cipher_msg, tag_msg, aad=b"A->B")
print("B got message:", plaintext)

# B produces proof-of-identity to A: sign Na || Nb || hKs
to_sign_by_B = Na + Nb + hKs_recv
sig_B = B_priv.sign(
    to_sign_by_B,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256()
)

# B -> A: sends sig_B
# -------- Back on A -------------
# A verifies B's signature using B_pub
try:
    B_pub.verify(
        sig_B,
        Na + Nb + hKs,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    print("A: signature from B is valid -> B authenticated to A")
except Exception as e:
    raise SystemExit("A: signature verification failed: " + str(e))

# If both verifications succeed, both parties are mutually authenticated and share Ks.