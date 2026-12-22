"""Clé ElGamal du serveur, utilisée pour chiffrer les secrets TOTP au repos.

La paire de clés est générée une seule fois et conservée dans la
collection `server_keys` de MongoDB. Les valeurs sont stockées sous
forme de chaînes : MongoDB ne peut pas représenter les entiers de plus
de 64 bits utilisés en cryptographie.

Paramètres de démonstration (512 bits) : la génération de paramètres
plus grands en Python pur prendrait plusieurs minutes. Cette limite est
documentée pour l'article scientifique ; un déploiement réel utiliserait
une bibliothèque éprouvée (par ex. cryptography) avec des paramètres
de 2048 bits et plus.
"""

from backend.services.database import db
from shared.crypto import elgamal


_KEY_NAME = "server_elgamal"
_KEYPAIR_BITS = 512

_KEY_FIELDS = ("p", "q", "g", "x", "y")


def get_server_elgamal_keypair() -> dict:
    """Renvoie la paire de clés ElGamal du serveur, en la créant si besoin."""

    document = db.server_keys.find_one({"name": _KEY_NAME})

    if document:
        stored = document["keypair"]

        return {field: int(stored[field]) for field in _KEY_FIELDS}

    keypair = elgamal.generate_keypair(bits=_KEYPAIR_BITS)

    db.server_keys.update_one(
        {"name": _KEY_NAME},
        {
            "$set": {
                "keypair": {
                    field: str(keypair[field]) for field in _KEY_FIELDS
                },
                "bits": _KEYPAIR_BITS,
            }
        },
        upsert=True,
    )

    return keypair
