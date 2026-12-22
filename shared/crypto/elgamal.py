"""Cryptosystème ElGamal — implémentation pédagogique.

Paramètres du système (groupe multiplicatif Z_p*) :
  - p : nombre premier sûr, p = 2q + 1 (q premier aussi)
  - g : générateur du sous-groupe d'ordre q (g = h^2 mod p, h ≠ ±1)
  - clé privée : x aléatoire dans [2, q-1]
  - clé publique : y = g^x mod p

Chiffrement (probabiliste) d'un message m < q :
  - aléa k dans [2, q-1]
  - c1 = g^k mod p
  - c2 = m * y^k mod p
  Déchiffrement : s = c1^x mod p ; m = c2 * s^(-1) mod p

Signature (variante d'ElGamal, distincte du chiffrement) :
  - aléa k premier avec p-1
  - r = g^k mod p
  - s = (H(m) - x*r) * k^(-1) mod (p-1)
  - vérification : g^H(m) ≡ y^r * r^s (mod p)
"""

import hashlib
import random

from shared.crypto.rsa import is_probable_prime, generate_prime


def generate_keypair(bits: int = 2048) -> dict:
    """Génère les paramètres et la paire de clés ElGamal.

    AVERTISSEMENT : des paramètres inférieurs à 512 bits ne sont
    acceptés que pour les démonstrations pédagogiques sur appareil
    mobile (la recherche d'un premier sûr est très coûteuse en Python
    pur). Ils ne doivent jamais être utilisés pour une protection réelle.
    """

    if bits < 256:
        raise ValueError("Taille des paramètres ElGamal trop petite.")

    # Recherche d'un premier sûr p = 2q + 1
    while True:
        q = generate_prime(bits - 1)
        p = 2 * q + 1

        if is_probable_prime(p):
            break

    # Générateur du sous-groupe d'ordre q
    while True:
        h = random.randrange(2, p - 1)
        g = pow(h, 2, p)

        if g != 1:
            break

    x = random.randrange(2, q)
    y = pow(g, x, p)

    return {"p": p, "q": q, "g": g, "x": x, "y": y}


def public_key(keypair: dict) -> dict:
    return {"p": keypair["p"], "q": keypair["q"], "g": keypair["g"], "y": keypair["y"]}


def encrypt_int(message: int, pub: dict) -> tuple:
    """Chiffre un entier m < q. Renvoie la paire (c1, c2)."""

    p, q, g, y = pub["p"], pub["q"], pub["g"], pub["y"]

    if not 0 <= message < q:
        raise ValueError("Le message doit vérifier 0 <= m < q.")

    k = random.randrange(2, q)

    c1 = pow(g, k, p)
    c2 = (message * pow(y, k, p)) % p

    return (c1, c2)


def decrypt_int(ciphertext: tuple, keypair: dict) -> int:
    """Déchiffre (c1, c2)."""

    p, x = keypair["p"], keypair["x"]
    c1, c2 = ciphertext

    if not (0 <= c1 < p and 0 <= c2 < p):
        raise ValueError("Chiffré invalide (valeurs hors de [0, p)).")

    s = pow(c1, x, p)
    s_inv = pow(s, -1, p)

    return (c2 * s_inv) % p


def encrypt_bytes(data: bytes, pub: dict) -> tuple:
    """Chiffre des octets traités comme un grand entier."""

    q = pub["q"]
    message = int.from_bytes(data, "big")

    if message >= q:
        raise ValueError(
            "Données trop longues pour les paramètres ElGamal "
            f"(maximum {(q.bit_length() - 1) // 8} octets)."
        )

    return encrypt_int(message, pub)


def decrypt_bytes(ciphertext: tuple, keypair: dict, length: int) -> bytes:
    """Déchiffre vers exactement `length` octets."""

    message = decrypt_int(ciphertext, keypair)

    return message.to_bytes(length, "big")


def _digest(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def sign(data: bytes, keypair: dict) -> tuple:
    """Signe `data` avec la variante signature d'ElGamal. Renvoie (r, s)."""

    p, q, g, x = keypair["p"], keypair["q"], keypair["g"], keypair["x"]

    h = _digest(data) % (p - 1)

    while True:
        k = random.randrange(2, p - 1)

        if math_gcd(k, p - 1) == 1:
            break

    r = pow(g, k, p)
    s = ((h - x * r) * pow(k, -1, p - 1)) % (p - 1)

    if s == 0:
        return sign(data, keypair)

    return (r, s)


def verify_signature(data: bytes, signature: tuple, pub: dict) -> bool:
    """Vérifie une signature (r, s)."""

    p, q, g, y = pub["p"], pub["q"], pub["g"], pub["y"]

    if not isinstance(signature, tuple) or len(signature) != 2:
        return False

    r, s = signature

    if not (0 < r < p and 0 < s < p - 1):
        return False

    h = _digest(data) % (p - 1)

    left = pow(g, h, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p

    return left == right


def math_gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b

    return a
