#!/usr/bin/env python3
"""Generate test vectors for internal/bwcrypto with an independent implementation.

The Go code is checked against values produced here by Python's hashlib and the
`cryptography` package, so that a mistake in the Go implementation cannot hide
behind a matching mistake in its own tests.

Usage: python3 gen_vectors.py > vectors.json   (needs cryptography >= 44)

The RSA key pair and the RSA ciphertexts are random, so every run produces a
different but equally valid file.
"""
import base64, hashlib, hmac, json, os

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

b64 = lambda b: base64.b64encode(b).decode()


def stretch(master_key):
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(master_key)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(master_key)
    return enc + mac


def enc_string(key64, iv, plaintext):
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    c = Cipher(algorithms.AES(key64[:32]), modes.CBC(iv)).encryptor()
    ct = c.update(padded) + c.finalize()
    tag = hmac.new(key64[32:], iv + ct, hashlib.sha256).digest()
    return "2.%s|%s|%s" % (b64(iv), b64(ct), b64(tag))


password = "correct horse battery staple".encode()
email_raw = "  Service.User@Example.COM "
salt = email_raw.strip().lower().encode()

pbkdf2_cfg = {"iterations": 600000}
pbkdf2_key = hashlib.pbkdf2_hmac("sha256", password, salt, pbkdf2_cfg["iterations"], 32)

argon_cfg = {"iterations": 3, "memoryMiB": 64, "parallelism": 4}
argon_key = Argon2id(
    salt=hashlib.sha256(salt).digest(), length=32, iterations=argon_cfg["iterations"],
    lanes=argon_cfg["parallelism"], memory_cost=argon_cfg["memoryMiB"] * 1024,
).derive(password)

stretched = stretch(pbkdf2_key)
password_hash = hashlib.pbkdf2_hmac("sha256", pbkdf2_key, password, 1, 32)

user_key = bytes(range(64))
org_key = bytes(range(64, 128))
item_key = bytes(range(128, 192))
iv = bytes(range(16))

priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
priv_der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
pub_der = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
oaep = lambda h: padding.OAEP(mgf=padding.MGF1(algorithm=h), algorithm=h, label=None)

out = {
    "password": password.decode(),
    "email": email_raw,
    "pbkdf2": {**pbkdf2_cfg, "masterKey": pbkdf2_key.hex()},
    "argon2id": {**argon_cfg, "masterKey": argon_key.hex()},
    "stretchedMasterKey": stretched.hex(),
    "masterPasswordHash": b64(password_hash),
    "userKey": user_key.hex(),
    "protectedUserKey": enc_string(stretched, iv, user_key),
    "protectedPrivateKey": enc_string(user_key, iv, priv_der),
    "publicKeyDER": b64(pub_der),
    "orgKey": org_key.hex(),
    "orgKeyWrappedSha1": "4." + b64(priv.public_key().encrypt(org_key, oaep(hashes.SHA1()))),
    "orgKeyWrappedSha256": "3." + b64(priv.public_key().encrypt(org_key, oaep(hashes.SHA256()))),
    "itemKey": item_key.hex(),
    "protectedItemKey": enc_string(org_key, iv, item_key),
    "fields": [
        {"plaintext": p, "encrypted": enc_string(item_key, os.urandom(16), p.encode())}
        for p in ["", "a", "exactly16bytes!!", "s3cr3t-p4ssw0rd", "unicode ✓ ключ 鍵", "x" * 1000]
    ],
}
print(json.dumps(out, indent=2, ensure_ascii=False))
