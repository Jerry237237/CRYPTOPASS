"""Implémentation du mécanisme TOTP défini par la RFC 6238.

Le TOTP (Time-Based One-Time Password) repose sur le HOTP (RFC 4226) :
un code est dérivé d'un HMAC entre un secret partagé et un compteur.
Dans le TOTP, le compteur est dérivé du temps :
    T = floor(unix_time / period)      (period = 30 secondes par défaut)

Le code à N chiffres est obtenu par troncature dynamique du HMAC
(31 bits extraits à un décalage déterminé par le dernier octet),
puis réduction modulo 10^N.

Ce module est volontairement implémenté avec la bibliothèque standard
uniquement (hmac, struct, base64, hashlib) afin que chaque étape
mathématique soit explicitement visible et testable.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


DEFAULT_PERIOD = 30
DEFAULT_DIGITS = 6
DEFAULT_ALGORITHM = "SHA1"


def generate_secret(length_bytes: int = 20) -> str:
    """Génère un secret aléatoire encodé en base32 (sans remplissage '=')."""

    raw = secrets.token_bytes(length_bytes)

    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _decode_secret(secret_b32: str) -> bytes:
    """Décode un secret base32 en acceptant ou non le remplissage '='."""

    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)

    return base64.b32decode(padded)


def hotp(
    secret_b32: str,
    counter: int,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """Calcule le code HOTP (RFC 4226) pour un compteur donné."""

    key = _decode_secret(secret_b32)
    message = struct.pack(">Q", counter)

    # hmac accepte le nom de l'algorithme en minuscules ("sha1", "sha256"...)
    digest = hmac.new(key, message, algorithm.lower()).digest()

    # Troncature dynamique : le dernier octet détermine l'offset (0 à 15)
    offset = digest[-1] & 0x0F

    # 4 octets extraits, bit de poids fort masqué -> entier de 31 bits
    code_int = (
        struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    ) % (10 ** digits)

    return str(code_int).zfill(digits)


def time_counter(timestamp: float | None = None, period: int = DEFAULT_PERIOD) -> int:
    """Convertit un instant (unix time) en compteur TOTP."""

    if timestamp is None:
        timestamp = time.time()

    return int(timestamp // period)


def find_matching_counter(
    secret_b32: str,
    code: str,
    timestamp: float | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    window: int = 1,
    algorithm: str = DEFAULT_ALGORITHM,
) -> int | None:
    """Cherche le compteur dont le code correspond, dans une fenêtre de dérive.

    Renvoie le compteur correspondant si le code est valide, sinon None.
    La fenêtre `window = 1` accepte le code de la période précédente ou
    suivante, pour tolérer un léger désalignement des horloges.
    """

    if timestamp is None:
        timestamp = time.time()

    if not (isinstance(code, str) and code.isdigit() and len(code) == digits):
        return None

    current_counter = time_counter(timestamp, period)

    for drift in range(-window, window + 1):
        candidate_counter = current_counter + drift
        expected = hotp(secret_b32, candidate_counter, digits, algorithm)

        if hmac.compare_digest(expected, code):
            return candidate_counter

    return None


def verify(
    secret_b32: str,
    code: str,
    timestamp: float | None = None,
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    window: int = 1,
    algorithm: str = DEFAULT_ALGORITHM,
) -> bool:
    """Vérifie un code TOTP. Renvoie True si le code est valide."""

    return (
        find_matching_counter(
            secret_b32,
            code,
            timestamp,
            period,
            digits,
            window,
            algorithm,
        )
        is not None
    )


def provisioning_uri(
    secret_b32: str,
    account_name: str,
    issuer: str = "LARACRYPT",
    period: int = DEFAULT_PERIOD,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str:
    """Construit l'URI otpauth:// standard (compatible Google Authenticator)."""

    label = quote(f"{issuer}:{account_name}", safe="")

    parameters = (
        f"secret={secret_b32}"
        f"&issuer={quote(issuer, safe='')}"
        f"&algorithm={algorithm}"
        f"&digits={digits}"
        f"&period={period}"
    )

    return f"otpauth://totp/{label}?{parameters}"
