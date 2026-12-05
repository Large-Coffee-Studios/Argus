"""Curated signatures. Keep package presence separate from algorithm evidence."""

from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class Asset:
    kind: str
    name: str
    assessment: str
    primitive: str = ""


IMPORTS = {
    "cryptography": "cryptography",
    "nacl": "pynacl",
    "pqcrypto": "pqcrypto",
    "Cryptodome": "pycryptodomex",
    # Multiple distributions provide Crypto. Preserve the observed module name.
    "Crypto": "Crypto (Python module)",
    "hashlib": "hashlib (Python stdlib)",
    "ssl": "ssl (Python stdlib)",
    "hmac": "hmac (Python stdlib)",
    "oqs": "oqs (Python module)",
}
PYPI = {"cryptography", "pynacl", "pycryptodome", "pycryptodomex", "pqcrypto",
        "liboqs-python", "pyopenssl", "rsa", "bcrypt", "argon2-cffi"}
NPM = {"crypto-js", "node-forge", "tweetnacl", "libsodium-wrappers",
       "libsodium-wrappers-sumo", "elliptic", "jose", "@noble/curves",
       "@noble/hashes", "@noble/ciphers", "@noble/post-quantum"}


def library(name: str) -> Asset:
    return Asset("library", name, "identify-use")


def algorithm(name: str, assessment: str, primitive: str) -> Asset:
    return Asset("cryptographic-asset", name, assessment, primitive)


RSA = algorithm("RSA", "migration-candidate", "unknown")
EC = algorithm("Elliptic-curve key pair", "migration-candidate", "unknown")
ECDSA = algorithm("ECDSA", "migration-candidate", "signature")
ECDH = algorithm("ECDH", "migration-candidate", "key-agree")
AES = algorithm("AES", "review-parameters", "block-cipher")
BASE = "cryptography.hazmat.primitives."
CALLS = {
    BASE + "asymmetric.rsa.generate_private_key": RSA,
    BASE + "asymmetric.dh.generate_parameters": algorithm("Diffie-Hellman", "migration-candidate", "key-agree"),
    BASE + "asymmetric.dsa.generate_private_key": algorithm("DSA", "migration-candidate", "signature"),
    BASE + "asymmetric.ec.generate_private_key": EC,
    BASE + "asymmetric.ec.ECDSA": ECDSA,
    BASE + "asymmetric.ec.ECDH": ECDH,
    BASE + "ciphers.algorithms.AES": AES,
    BASE + "ciphers.aead.AESGCM": algorithm("AES-GCM", "review-parameters", "ae"),
}
for name, primitive in (("Ed25519", "signature"), ("Ed448", "signature"),
                        ("X25519", "key-agree"), ("X448", "key-agree")):
    prefix = BASE + f"asymmetric.{name.lower()}.{name}PrivateKey."
    for method in ("generate", "from_private_bytes"):
        CALLS[prefix + method] = algorithm(name, "migration-candidate", primitive)

for provider in ("Crypto", "Cryptodome"):
    CALLS[provider + ".PublicKey.RSA.generate"] = RSA
    CALLS[provider + ".Cipher.AES.new"] = AES

for size in (224, 256, 384, 512):
    digest = algorithm(f"SHA-{size}", "review-parameters", "hash")
    CALLS[f"hashlib.sha{size}"] = digest
    CALLS[BASE + f"hashes.SHA{size}"] = digest

for family, group, sizes, primitive, methods in (
    ("ML-KEM", "kem", (512, 768, 1024), "kem", ("generate_keypair", "encrypt", "decrypt")),
    ("ML-DSA", "sign", (44, 65, 87), "signature", ("generate_keypair", "sign", "verify")),
):
    for size in sizes:
        name = f"{family}-{size}"
        for method in methods:
            module = name.lower().replace("-", "_")
            CALLS[f"pqcrypto.{group}.{module}.{method}"] = algorithm(name, "pqc-observed", primitive)
