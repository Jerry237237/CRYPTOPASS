"""Cryptosystème RSA — implémentation pédagogique.

Principes :
  - n = p*q, phi(n) = (p-1)(q-1)
  - clé publique (n, e), clé privée (n, d) avec e*d ≡ 1 (mod phi(n))
  - chiffrement : c = m^e mod n ; déchiffrement : m = c^d mod n
  - signature : s = H(m)^d mod n ; vérification : H(m) =?= s^e mod n

AVERTISSEMENT SCIENTIFIQUE :
  Ce module implémente un RSA « de manuel », sans remplissage (pas de
  OAEP pour le chiffrement, pas de PSS pour la signature). Il est
  utilisé ici uniquement pour :
    - signer le condensé SHA-256 d'un défi (défi-réponse),
    - l'étude expérimentale exigée par le sujet (clés jusqu'à 4096 bits).
  Un RSA de production utiliserait une bibliothèque éprouvée avec
  remplissage ; le RSA brut sans remplissage est vulnérable aux
  attaques connues (chiffrement déterministe, malleabilité).
"""

import hashlib
import math
import random

PUBLIC_EXPONENT = 65537

# Petits premiers pour le pré-test de primalité
_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Test de primalité de Miller-Rabin (probabiliste)."""

    if n < 2:
        return False

    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p

    # Écrire n-1 = d * 2^r avec d impair
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)

        if x in (1, n - 1):
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits: int) -> int:
    """Génère un nombre premier probable de `bits` bits."""

    if bits < 2:
        raise ValueError("Un premier doit avoir au moins 2 bits.")

    while True:
        candidate = (
            random.getrandbits(bits)
            | (1 << (bits - 1))   # force le bit de poids fort
            | 1                   # force l'impair
        )

        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = PUBLIC_EXPONENT) -> dict:
    """Génère une paire de clés RSA.

    Renvoie un dictionnaire : n, e (publics) et d, p, q (privés).
    """

    if bits < 512:
        raise ValueError("Taille de clé RSA trop petite (512 bits minimum).")

    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)

        if p == q:
            continue

        n = p * q

        # Garantir exactement la taille demandée (le produit peut faire
        # bits-1 bits selon les facteurs)
        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)

        if math.gcd(e, phi) != 1:
            continue

        d = pow(e, -1, phi)

        return {"n": n, "e": e, "d": d, "p": p, "q": q}


def encrypt_int(message: int, public_key: dict) -> int:
    """Chiffre un entier m avec 0 <= m < n : c = m^e mod n."""

    n = public_key["n"]

    if not 0 <= message < n:
        raise ValueError("Le message doit vérifier 0 <= m < n.")

    return pow(message, public_key["e"], n)


def decrypt_int(ciphertext: int, private_key: dict) -> int:
    """Déchiffre un entier : m = c^d mod n."""

    n = private_key["n"]

    if not 0 <= ciphertext < n:
        raise ValueError("Le chiffré doit vérifier 0 <= c < n.")

    return pow(ciphertext, private_key["d"], n)


def _digest_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def sign(data: bytes, private_key: dict) -> int:
    """Signe le condensé SHA-256 de `data` : s = H(m)^d mod n."""

    n = private_key["n"]
    h = _digest_int(data)

    if h >= n:
        raise ValueError("La clé est trop petite pour signer (256 bits requis).")

    return pow(h, private_key["d"], n)


def verify(data: bytes, signature: int, public_key: dict) -> bool:
    """Vérifie une signature : H(m) =?= s^e mod n."""

    if not isinstance(signature, int) or not 0 <= signature < public_key["n"]:
        return False

    h = _digest_int(data)
    recovered = pow(signature, public_key["e"], public_key["n"])

    return recovered == h
