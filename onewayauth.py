from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# ---------- KEY GENERATION ----------
# A: signing key (private) + public key
A_sign_priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
A_sign_pub  = A_sign_priv.public_key()

# B: encryption key pair (RSA)
B_enc_priv = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)
B_enc_pub = B_enc_priv.public_key()

# ---------- A CREATES MESSAGE M ----------
M = input("Enter message M that A wants to send to B: ").encode("utf-8")

# ==========================================================
# A -> B:  C = E_PUb(  len(sig) || sig || M  )
# where sig = Sign_A(M)
# ==========================================================

# Step 1: A computes digital signature on M (authentication)
sig = A_sign_priv.sign(
    M,
    ec.ECDSA(hashes.SHA256())
)

# build packet = len(sig) (4 bytes) || sig || M
sig_len = len(sig).to_bytes(4, "big")
packet = sig_len + sig + M   # conceptually: M || Sig_A(M)

# Step 2: A encrypts packet with B's public RSA key (confidentiality)
ciphertext = B_enc_pub.encrypt(
    packet,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)



# ----------------------- B SIDE ----------------------------

# Step 3: B decrypts with his private RSA key
plain_packet = B_enc_priv.decrypt(
    ciphertext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# parse len(sig), sig, M
recv_sig_len = int.from_bytes(plain_packet[:4], "big")
recv_sig = plain_packet[4:4 + recv_sig_len]
recv_M = plain_packet[4 + recv_sig_len:]

print("B recovered message M:", recv_M.decode("utf-8"))

# Step 4: B verifies signature using A's public key
try:
    A_sign_pub.verify(
        recv_sig,
        recv_M,
        ec.ECDSA(hashes.SHA256())
    )
    print("\nSignature VALID -> one-way authentication SUCCESS.")
    print("Confidentiality: M and its signature were protected inside E_PUb(...).")
except Exception as e:
    print("\nSignature INVALID -> authentication FAILED.")
    print("Error:", e)