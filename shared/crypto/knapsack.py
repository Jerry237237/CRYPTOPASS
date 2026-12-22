"""Cryptosystème du sac à dos de Merkle-Hellman — implémentation pédagogique.

Principe :
  - clé privée : suite supercroissante w (chaque élément > somme des
    précédents), un module q > somme(w), un multiplicateur r premier
    avec q
  - clé publique : b_i = r * w_i mod q
  - chiffrement d'un bloc de bits : c = somme(b_i pour les bits à 1)
  - déchiffrement : c' = c * r^(-1) mod q, résolution gloutonne de w

AVERTISSEMENT SCIENTIFIQUE :
  Le cryptosystème de Merkle-Hellman a été cryptanalysé :
    - Shamir (1982) : attaque en temps polynomial sur l'instance
      originale ;
    - Lagarias et Odlyzko (1983) : attaque par réduction de réseau
      (LLL) sur les instances de faible densité.
  Ce module est réalisé pour l'étude expérimentale exigée par le sujet
  (mesures, comparaison, démonstration des calculs) et ne doit JAMAIS
  être présenté comme un mécanisme de protection moderne.
"""

import random


def generate_keypair(length: int = 16, growth_bits: int = 64) -> dict:
    """Génère une instance Merkle-Hellman.

    length : nombre d'éléments de la suite (donc taille de bloc en bits).
    growth_bits : marge de croissance entre les éléments supercroissants.
    """

    if length < 2:
        raise ValueError("La suite doit contenir au moins 2 éléments.")

    # Suite supercroissante w
    w = []
    total = 0

    for _ in range(length):
        next_value = total + random.randint(1, 1 << growth_bits)
        w.append(next_value)
        total += next_value

    # Module q > somme(w) ; multiplicateur r premier avec q
    q = total + random.randint(1, 1 << growth_bits)

    while True:
        r = random.randrange(2, q)

        if _gcd(r, q) == 1:
            break

    # Clé publique : b_i = r * w_i mod q
    b = [(r * w_i) % q for w_i in w]

    return {
        "w": w,
        "q": q,
        "r": r,
        "b": b,
    }


def public_key(keypair: dict) -> dict:
    return {"b": keypair["b"], "q": keypair["q"]}


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b

    return a


def encrypt_block(bits: list, pub: dict) -> int:
    """Chiffre un bloc de `len(b)` bits (0/1) : somme des b_i sélectionnés."""

    b = pub["b"]

    if len(bits) != len(b):
        raise ValueError(
            f"Le bloc doit contenir exactement {len(b)} bits."
        )

    if any(bit not in (0, 1) for bit in bits):
        raise ValueError("Les bits doivent valoir 0 ou 1.")

    return sum(b_i for b_i, bit in zip(b, bits) if bit == 1)


def decrypt_block(ciphertext: int, keypair: dict) -> list:
    """Déchiffre un bloc par résolution gloutonne sur la suite privée."""

    w, q, r = keypair["w"], keypair["q"], keypair["r"]

    if ciphertext < 0:
        raise ValueError("Chiffré invalide (valeur négative).")

    # La somme des éléments publics peut dépasser q : la réduction
    # modulaire suivante restaure c' = somme(w_i) < q.
    c_prime = (ciphertext * pow(r, -1, q)) % q

    bits = [0] * len(w)

    # Résolution gloutonne : du plus grand élément au plus petit
    for i in range(len(w) - 1, -1, -1):
        if c_prime >= w[i]:
            bits[i] = 1
            c_prime -= w[i]

    if c_prime != 0:
        raise ValueError("Bloc corrompu : déchiffrement impossible.")

    return bits


def _bytes_to_padded_bits(data: bytes, block_size: int) -> tuple:
    """Convertit des octets en blocs de bits, complétés à la taille de bloc.

    Renvoie (blocs de bits, nombre total de bits utiles).
    """

    all_bits = []

    for byte in data:
        for i in range(7, -1, -1):
            all_bits.append((byte >> i) & 1)

    useful_bits = len(all_bits)

    while len(all_bits) % block_size != 0:
        all_bits.append(0)

    blocks = [
        all_bits[i:i + block_size]
        for i in range(0, len(all_bits), block_size)
    ]

    return blocks, useful_bits


def encrypt_bytes(data: bytes, pub: dict) -> tuple:
    """Chiffre des octets. Renvoie (liste de chiffrés, bits utiles)."""

    if not data:
        raise ValueError("Les données ne peuvent pas être vides.")

    blocks, useful_bits = _bytes_to_padded_bits(data, len(pub["b"]))

    ciphertexts = [encrypt_block(block, pub) for block in blocks]

    return ciphertexts, useful_bits


def decrypt_bytes(ciphertexts: list, useful_bits: int, keypair: dict) -> bytes:
    """Déchiffre une liste de chiffrés vers `useful_bits` bits utiles."""

    if useful_bits <= 0:
        raise ValueError("Le nombre de bits utiles doit être positif.")

    all_bits = []

    for ciphertext in ciphertexts:
        all_bits.extend(decrypt_block(ciphertext, keypair))

    all_bits = all_bits[:useful_bits]

    out = bytearray()

    for i in range(0, len(all_bits), 8):
        byte_bits = all_bits[i:i + 8]
        value = 0

        for bit in byte_bits:
            value = (value << 1) | bit

        out.append(value)

    return bytes(out)
