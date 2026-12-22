"""Moteur OTP — code à 6 chiffres renouvelé toutes les 30 secondes.

Le compteur temporel est t = floor(timestamp / 30). Le code est obtenu
en appliquant l'algorithme cryptographique du compte à ce compteur,
puis en réduisant le résultat modulo 10^6 :

  - RSA        : signature déterministe s = H(t)^d mod n -> s mod 10^6
  - ELGAMAL    : signature (r, s) à aléa k dérivé de t (déterministe)
                 -> (r + s) mod 10^6
  - KNAPSACK   : chiffrement Merkle-Hellman des 32 bits du compteur
                 -> c mod 10^6

Chaque génération produit également une PREUVE cryptographique
(signature RSA, signature ElGamal, chiffré Merkle-Hellman) qui permet
au vérificateur (module mobile/verifier.py) de contrôler le code par la
voie cryptographique indépendante — vérification de signature par clé
publique ou déchiffrement — sans relancer la génération.

La documentation mathématique complète des trois constructions se
trouve dans docs/constructions_crypto.md.
"""

import hashlib
import math
import struct
import time

from shared.crypto import rsa as rsa_crypto
from shared.crypto import elgamal as elgamal_crypto
from shared.crypto import knapsack as knapsack_crypto

WINDOW_SECONDS = 30
DIGITS = 6
_MODULUS = 10 ** DIGITS

ALGORITHMS = ("RSA", "ELGAMAL", "KNAPSACK")


def time_counter(timestamp: float = None, window: int = WINDOW_SECONDS) -> int:
    """Discretise l'horodatage : t = floor(timestamp / window)."""
    if timestamp is None:
        timestamp = time.time()
    return int(timestamp // window)


def remaining_seconds(timestamp: float = None, window: int = WINDOW_SECONDS) -> int:
    if timestamp is None:
        timestamp = time.time()
    return int(window - (timestamp % window))


def _counter_bytes(t: int) -> bytes:
    return struct.pack(">Q", t & 0xFFFFFFFFFFFFFFFF)


def _digest_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


# ----------------------------------------------------------------------
# Validation des paramètres (gestion des clés invalides)
# ----------------------------------------------------------------------

def validate_keys(algo: str, keys: dict) -> None:
    """Vérifie la cohérence mathématique des clés d'un compte.

    Lève ValueError avec un message explicite si un paramètre manque,
    n'est pas un entier, ou viole une propriété du cryptosystème.
    """
    if algo not in ALGORITHMS:
        raise ValueError(f"Algorithme inconnu : {algo}")
    if not isinstance(keys, dict):
        raise ValueError("Les clés doivent être un dictionnaire de paramètres.")

    def _int(name):
        value = keys.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"Paramètre {algo} invalide : « {name} » "
                             "est manquant ou n'est pas un entier.")
        return value

    if algo == "RSA":
        n, e, d = _int("n"), _int("e"), _int("d")
        if n <= 0 or d <= 0:
            raise ValueError("RSA invalide : n et d doivent être positifs.")
        if n.bit_length() < 256:
            raise ValueError("RSA invalide : n doit dépasser 256 bits "
                             "pour contenir le condensé SHA-256.")
        # Cohérence signature / vérification sur un témoin
        witness = b"laracrypt-check"
        if _digest_int(witness) >= n:
            raise ValueError("RSA invalide : n trop petit pour le témoin de test.")
        if rsa_crypto.verify(witness, rsa_crypto.sign(witness, keys),
                             {"n": n, "e": e}):
            return
        raise ValueError("RSA invalide : la paire (n, e, d) ne vérifie pas "
                         "s^e ≡ H(m) (mod n).")

    if algo == "ELGAMAL":
        p, q, g, x, y = _int("p"), _int("q"), _int("g"), _int("x"), _int("y")
        if p <= 2 or q <= 1 or not (1 < g < p):
            raise ValueError("ElGamal invalide : paramètres hors domaine.")
        if p != 2 * q + 1:
            raise ValueError("ElGamal invalide : p doit valoir 2q + 1 "
                             "(premier sûr).")
        if not (1 < x < q):
            raise ValueError("ElGamal invalide : la clé privée x doit être "
                             "dans ]1, q[.")
        if pow(g, x, p) != y:
            raise ValueError("ElGamal invalide : y ≠ g^x mod p "
                             "(clé publique incohérente).")
        return

    # KNAPSACK
    w, b = keys.get("w"), keys.get("b")
    if not isinstance(w, list) or not isinstance(b, list):
        raise ValueError("Merkle-Hellman invalide : w et b doivent être "
                         "des listes d'entiers.")
    q, r = _int("q"), _int("r")
    if len(w) != len(b) or len(w) < 2:
        raise ValueError("Merkle-Hellman invalide : w et b doivent avoir "
                         "la même longueur (>= 2).")
    if any(not isinstance(v, int) or v <= 0 for v in w):
        raise ValueError("Merkle-Hellman invalide : la suite w doit être "
                         "positive.")
    total = 0
    for value in w:
        if value <= total:
            raise ValueError("Merkle-Hellman invalide : la suite w n'est pas "
                             "supercroissante.")
        total += value
    if q <= total:
        raise ValueError("Merkle-Hellman invalide : q doit dépasser somme(w).")
    if math.gcd(r, q) != 1:
        raise ValueError("Merkle-Hellman invalide : r doit être premier avec q.")
    if any(b[i] != (r * w[i]) % q for i in range(len(w))):
        raise ValueError("Merkle-Hellman invalide : b ≠ r·w mod q.")


def generate_keys(algo: str) -> dict:
    """Génère une paire de clés de simulation pour l'algorithme demandé."""
    if algo == "RSA":
        keys = rsa_crypto.generate_keypair(bits=512)
    elif algo == "ELGAMAL":
        keys = elgamal_crypto.generate_keypair(bits=384)
    elif algo == "KNAPSACK":
        keys = knapsack_crypto.generate_keypair(length=32, growth_bits=16)
    else:
        raise ValueError(f"Algorithme inconnu : {algo}")
    validate_keys(algo, keys)
    return keys


# ----------------------------------------------------------------------
# RSA — signature déterministe du compteur
# ----------------------------------------------------------------------

def _otp_rsa(t: int, keys: dict):
    start = time.perf_counter()
    proof = rsa_crypto.sign(_counter_bytes(t), keys)
    code = proof % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms, proof


# ----------------------------------------------------------------------
# ElGamal — signature à aléa déterministe (k dérivé du compteur)
# ----------------------------------------------------------------------

def _elgamal_deterministic_sign(t: int, keys: dict):
    p, g, x = keys["p"], keys["g"], keys["x"]
    message = _counter_bytes(t)
    h = _digest_int(message) % (p - 1)

    # Aléa k déterministe, premier avec p-1, dérivé du compteur :
    # client et serveur retrouvent le même (r, s) sans échange réseau.
    for nonce in range(1000):
        seed = message + struct.pack(">I", nonce)
        k = int.from_bytes(hashlib.sha256(b"k" + seed).digest(), "big")
        k = k % (p - 2) + 1
        if math.gcd(k, p - 1) == 1:
            break

    r = pow(g, k, p)
    s = ((h - x * r) * pow(k, -1, p - 1)) % (p - 1)
    return (r, s)


def _otp_elgamal(t: int, keys: dict):
    start = time.perf_counter()
    proof = _elgamal_deterministic_sign(t, keys)
    code = (proof[0] + proof[1]) % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms, proof


# ----------------------------------------------------------------------
# Merkle-Hellman (sac à dos) — chiffrement des 32 bits du compteur
# ----------------------------------------------------------------------

def counter_bits(t: int, block_size: int):
    """Bits (poids fort en tête) du compteur sur block_size bits."""
    return [(t >> (block_size - 1 - i)) & 1 for i in range(block_size)]


def _otp_knapsack(t: int, keys: dict):
    start = time.perf_counter()
    proof = knapsack_crypto.encrypt_block(counter_bits(t, len(keys["b"])), keys)
    code = proof % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms, proof


_GENERATORS = {
    "RSA": _otp_rsa,
    "ELGAMAL": _otp_elgamal,
    "KNAPSACK": _otp_knapsack,
}


def generate_otp(algo: str, keys: dict, t: int = None) -> dict:
    """Flux B : calcule le code du compte pour la fenêtre t.

    Renvoie {"otp": "482910", "remaining_sec": 17, "elapsed_ms": 0.42,
             "counter": t, "proof": <signature ou chiffré>}.
    Lève ValueError si les clés sont invalides.
    """
    if t is None:
        t = time_counter()
    validate_keys(algo, keys)

    code, elapsed_ms, proof = _GENERATORS[algo](t, keys)

    return {
        "otp": str(code).zfill(DIGITS),
        "remaining_sec": remaining_seconds(),
        "elapsed_ms": round(elapsed_ms, 3),
        "counter": t,
        "proof": proof,
    }


def verify_otp(algo: str, keys: dict, submitted: str, t_server: int = None,
               window: int = 1) -> dict:
    """Vérification par recalcul (voie « serveur qui régénère »).

    Accepte une dérive d'horloge de +/- `window` fenêtres (t-1, t, t+1).
    Cette voie suppose que le vérificateur connaît les mêmes clés de
    simulation ; la voie indépendante (mobile/verifier.py) contrôle la
    preuve cryptographique sans régénérer le code.
    """
    if t_server is None:
        t_server = time_counter()
    validate_keys(algo, keys)

    if not (isinstance(submitted, str) and submitted.strip().isdigit()):
        return {"valid": False, "matched_counter": None, "elapsed_ms": 0.0}

    start = time.perf_counter()
    submitted = submitted.strip()

    matched = None
    for drift in range(-window, window + 1):
        candidate = t_server + drift
        expected = _GENERATORS[algo](candidate, keys)[0]
        if str(expected).zfill(DIGITS) == submitted:
            matched = candidate
            break

    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return {
        "valid": matched is not None,
        "matched_counter": matched,
        "elapsed_ms": round(elapsed_ms, 3),
    }
