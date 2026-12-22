"""Moteur OTP — code à 6 chiffres renouvelé toutes les 30 secondes.

Le compteur temporel est t = floor(timestamp / 30). Le code est obtenu
en appliquant l'algorithme cryptographique du compte à ce compteur,
puis en réduisant le résultat modulo 10^6 :

  - RSA        : signature déterministe s = H(t)^d mod n -> s mod 10^6
  - ELGAMAL    : signature (r, s) à aléa k dérivé de t (déterministe)
                 -> (r + s) mod 10^6
  - KNAPSACK   : chiffrement Merkle-Hellman des 32 bits du compteur
                 -> c mod 10^6

Le module vérificateur (simulateur de service) recalcule le code
attendu avec les mêmes clés de simulation : les deux parties doivent
aboutir au même code, d'où des schémas déterministes.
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


def time_counter(timestamp: float = None, window: int = WINDOW_SECONDS) -> int:
    """Discretise l'horodatage : t = floor(timestamp / window)."""
    if timestamp is None:
        timestamp = time.time()
    return int(timestamp // window)


def remaining_seconds(timestamp: float = None, window: int = WINDOW_SECONDS) -> int:
    if timestamp is None:
        timestamp = time.time()
    return int(window - (timestamp % window))


def generate_keys(algo: str) -> dict:
    """Génère une paire de clés de simulation pour l'algorithme demandé."""
    if algo == "RSA":
        return rsa_crypto.generate_keypair(bits=512)
    if algo == "ELGAMAL":
        return elgamal_crypto.generate_keypair(bits=384)
    if algo == "KNAPSACK":
        return knapsack_crypto.generate_keypair(length=32, growth_bits=16)
    raise ValueError(f"Algorithme inconnu : {algo}")


def _counter_bytes(t: int) -> bytes:
    return struct.pack(">Q", t & 0xFFFFFFFFFFFFFFFF)


# ----------------------------------------------------------------------
# RSA — signature déterministe du compteur
# ----------------------------------------------------------------------

def _otp_rsa(t: int, keys: dict):
    start = time.perf_counter()
    signature = rsa_crypto.sign(_counter_bytes(t), keys)
    code = signature % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms


# ----------------------------------------------------------------------
# ElGamal — signature à aléa déterministe (k dérivé du compteur)
# ----------------------------------------------------------------------

def _elgamal_deterministic_sign(t: int, keys: dict):
    p, g, x = keys["p"], keys["g"], keys["x"]
    message = _counter_bytes(t)
    h = int.from_bytes(hashlib.sha256(message).digest(), "big") % (p - 1)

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
    r, s = _elgamal_deterministic_sign(t, keys)
    code = (r + s) % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms


# ----------------------------------------------------------------------
# Merkle-Hellman (sac à dos) — chiffrement des 32 bits du compteur
# ----------------------------------------------------------------------

def _otp_knapsack(t: int, keys: dict):
    start = time.perf_counter()
    block_size = len(keys["b"])
    bits = [(t >> (block_size - 1 - i)) & 1 for i in range(block_size)]
    cipher = knapsack_crypto.encrypt_block(bits, keys)
    code = cipher % _MODULUS
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return code, elapsed_ms


_GENERATORS = {
    "RSA": _otp_rsa,
    "ELGAMAL": _otp_elgamal,
    "KNAPSACK": _otp_knapsack,
}


def generate_otp(algo: str, keys: dict, t: int = None) -> dict:
    """Flux B : calcule le code du compte pour la fenêtre t.

    Renvoie {"otp": "482910", "remaining_sec": 17, "elapsed_ms": 0.42}.
    """
    if t is None:
        t = time_counter()

    if algo not in _GENERATORS:
        raise ValueError(f"Algorithme inconnu : {algo}")

    code, elapsed_ms = _GENERATORS[algo](t, keys)

    return {
        "otp": str(code).zfill(DIGITS),
        "remaining_sec": remaining_seconds(),
        "elapsed_ms": round(elapsed_ms, 3),
    }


def verify_otp(algo: str, keys: dict, submitted: str, t_server: int = None,
               window: int = 1) -> dict:
    """Flux D : recalcule le code attendu côté serveur et compare.

    Accepte une dérive d'horloge de +/- `window` fenêtres (t-1, t, t+1).
    Renvoie {"valid": bool, "matched_counter": int|None, "elapsed_ms": float}.
    """
    if t_server is None:
        t_server = time_counter()

    if algo not in _GENERATORS or not (submitted or "").isdigit():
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
