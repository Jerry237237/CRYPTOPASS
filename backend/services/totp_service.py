"""Gestion du second facteur TOTP côté serveur.

Le secret TOTP est généré à la demande de l'utilisateur (setup),
confirmé par un premier code valide (activation), puis utilisé lors
de la connexion (vérification avec protection anti-rejeu).

Le secret n'est jamais stocké en clair : il est chiffré avec ElGamal
par la clé du serveur (voir server_keys.py) et déchiffré uniquement
au moment de la vérification. Les comptes créés avant cette mesure
(anciens champs `totp_secret` en clair) restent supportés.
"""

from datetime import datetime, timezone

from backend.services.database import db
from backend.services.server_keys import get_server_elgamal_keypair
from shared.crypto import elgamal
from shared.totp import (
    DEFAULT_ALGORITHM,
    DEFAULT_DIGITS,
    DEFAULT_PERIOD,
    find_matching_counter,
    generate_secret,
    provisioning_uri,
)

TOTP_ISSUER = "LARACRYPT"


def _encrypt_totp_secret(secret: str) -> dict:
    """Chiffre le secret TOTP avec la clé ElGamal du serveur."""

    keypair = get_server_elgamal_keypair()
    secret_bytes = secret.encode("ascii")

    c1, c2 = elgamal.encrypt_bytes(secret_bytes, elgamal.public_key(keypair))

    return {"c1": str(c1), "c2": str(c2), "length": len(secret_bytes)}


def _decrypt_totp_secret(encrypted: dict) -> str:
    keypair = get_server_elgamal_keypair()

    ciphertext = (int(encrypted["c1"]), int(encrypted["c2"]))

    return elgamal.decrypt_bytes(ciphertext, keypair, encrypted["length"]).decode("ascii")


def get_user_totp_secret(user: dict) -> str | None:
    """Renvoie le secret TOTP de l'utilisateur, déchiffré si nécessaire."""

    encrypted = user.get("totp_secret_encrypted")

    if encrypted:
        return _decrypt_totp_secret(encrypted)

    # Comptes antérieurs au chiffrement au repos
    return user.get("totp_secret")


def setup_totp(user: dict) -> dict:
    """Génère un nouveau secret TOTP pour l'utilisateur (non activé)."""

    secret = generate_secret()

    db.users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "totp_secret_encrypted": _encrypt_totp_secret(secret),
                "totp_enabled": False,
                "totp_last_counter": -1,
                "totp_created_at": datetime.now(timezone.utc),
            },
            "$unset": {"totp_secret": ""},
        },
    )

    return {
        "secret": secret,
        "otpauth_uri": provisioning_uri(
            secret,
            user["email"],
            TOTP_ISSUER,
            DEFAULT_PERIOD,
            DEFAULT_DIGITS,
            DEFAULT_ALGORITHM,
        ),
        "digits": DEFAULT_DIGITS,
        "period": DEFAULT_PERIOD,
        "algorithm": DEFAULT_ALGORITHM,
    }


def activate_totp(user: dict, code: str) -> None:
    """Active la double authentification après validation d'un premier code."""

    secret = get_user_totp_secret(user)

    if not secret:
        raise ValueError("Aucun secret TOTP n'a été généré. Appelez d'abord /auth/totp/setup.")

    if user.get("totp_enabled"):
        raise ValueError("La double authentification est déjà activée sur ce compte.")

    matched_counter = find_matching_counter(secret, code)

    if matched_counter is None:
        raise ValueError("Code OTP invalide ou expiré.")

    db.users.update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "totp_enabled": True,
                "totp_last_counter": matched_counter,
                "totp_activated_at": datetime.now(timezone.utc),
            }
        },
    )


def verify_totp_for_login(user: dict, code: str) -> bool:
    """Vérifie un code OTP lors de la connexion, avec protection anti-rejeu.

    Un code déjà consommé (compteur inférieur ou égal au dernier compteur
    accepté) est refusé, même s'il est encore dans sa fenêtre de validité.
    """

    secret = get_user_totp_secret(user)

    if not secret or not user.get("totp_enabled"):
        return False

    matched_counter = find_matching_counter(secret, code)

    if matched_counter is None:
        return False

    last_counter = user.get("totp_last_counter", -1)

    if matched_counter <= last_counter:
        return False

    db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"totp_last_counter": matched_counter}},
    )

    return True
