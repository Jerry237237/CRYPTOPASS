"""Routes de la double authentification TOTP et du défi-réponse RSA.

Flux TOTP :
  1. POST /auth/totp/setup    (connecté)   -> génère le secret + URI otpauth
  2. POST /auth/totp/activate (connecté)   -> confirme par un premier code
  3. Connexion (login) -> 2fa_required + pre_auth_token (si 2FA activée)
  4. POST /auth/totp/login          -> vérifie le code, délivre le jeton

Flux RSA (défi-réponse, preuve de possession de la clé privée) :
  1. POST /auth/rsa/register        -> enregistre la clé publique
  2. GET  /auth/rsa/challenge       -> émet un nonce (TTL 5 minutes)
  3. POST /auth/rsa/challenge/verify-> vérifie la signature du nonce
"""

import secrets as secrets_module
from datetime import datetime, timezone

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.services.auth_service import get_current_user
from backend.services.database import db
from backend.services.token_service import (
    create_access_token,
    verify_preauth_token,
)
from backend.services.totp_service import (
    activate_totp,
    setup_totp,
    verify_totp_for_login,
)
from backend.services.history_service import (
    get_user_history,
    log_auth_event,
)
from shared.crypto import rsa


router = APIRouter(prefix="/auth", tags=["Double authentification"])

RSA_CHALLENGE_TTL_SECONDS = 300


class TotpCodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8, pattern=r"^[0-9]+$")


class TotpLoginRequest(BaseModel):
    pre_auth_token: str = Field(min_length=1, max_length=4096)
    code: str = Field(min_length=6, max_length=8, pattern=r"^[0-9]+$")


class RsaPublicKeyRequest(BaseModel):
    n: int = Field(gt=0)
    e: int = Field(gt=2)


class RsaSignatureRequest(BaseModel):
    signature: int = Field(gt=0)


@router.post("/totp/setup")
def setup_totp_route(current_user: dict = Depends(get_current_user)):
    if current_user.get("totp_enabled"):
        raise HTTPException(
            status_code=409,
            detail="La double authentification est déjà activée."
        )

    setup_data = setup_totp(current_user)

    return {
        "message": "Secret TOTP généré. Confirmez-le avec un premier code.",
        **setup_data
    }


@router.post("/totp/activate")
def activate_totp_route(
    data: TotpCodeRequest,
    current_user: dict = Depends(get_current_user)
):
    try:
        activate_totp(current_user, data.code)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    return {
        "message": "Double authentification activée avec succès."
    }


@router.post("/totp/login")
def totp_login(data: TotpLoginRequest):
    payload = verify_preauth_token(data.pre_auth_token)

    if payload is None:
        raise HTTPException(
            status_code=401,
            detail="Vérification expirée. Reconnectez-vous."
        )

    user = db.users.find_one({"_id": ObjectId(payload["sub"])})

    if not user or not user.get("totp_enabled"):
        raise HTTPException(
            status_code=401,
            detail="Vérification impossible pour ce compte."
        )

    if not verify_totp_for_login(user, data.code):
        log_auth_event(
            str(user["_id"]),
            "totp",
            False,
            "code_invalide"
        )

        raise HTTPException(
            status_code=401,
            detail="Code OTP invalide ou expiré."
        )

    log_auth_event(
        str(user["_id"]),
        "totp",
        True,
        "connexion_2fa"
    )

    token = create_access_token(str(user["_id"]))

    return {
        "message": "Connexion réussie.",
        "access_token": token,
        "token_type": "bearer",
        "expires_in": 1800,
        "user": {
            "id": str(user["_id"]),
            "username": user["username"],
            "email": user["email"]
        }
    }


# ---- Défi-réponse RSA ----

@router.post("/rsa/register")
def register_rsa_key(
    data: RsaPublicKeyRequest,
    current_user: dict = Depends(get_current_user)
):
    """Enregistre la clé publique RSA de l'utilisateur.

    La clé privée ne quitte jamais l'appareil : seul le mécanisme de
    défi-réponse permet de prouver sa possession.
    """

    if data.n.bit_length() < 4096:
        raise HTTPException(
            status_code=400,
            detail="La clé publique RSA doit faire au moins 4096 bits (exigence du projet)."
        )

    if data.e >= data.n:
        raise HTTPException(
            status_code=400,
            detail="Exposant public invalide."
        )

    db.users.update_one(
        {"_id": current_user["_id"]},
        {
            "$set": {
                "rsa_public": {"n": str(data.n), "e": str(data.e)},
                "rsa_registered_at": datetime.now(timezone.utc),
            }
        },
    )

    return {
        "message": "Clé publique RSA enregistrée.",
        "key_bits": data.n.bit_length()
    }


@router.get("/rsa/challenge")
def rsa_challenge(current_user: dict = Depends(get_current_user)):
    """Émet un nonce aléatoire à signer par la clé privée du client."""

    public_key = current_user.get("rsa_public")

    if not public_key:
        raise HTTPException(
            status_code=409,
            detail="Aucune clé publique RSA enregistrée pour ce compte."
        )

    nonce = secrets_module.token_hex(32)

    db.users.update_one(
        {"_id": current_user["_id"]},
        {
            "$set": {
                "rsa_challenge": {
                    "nonce": nonce,
                    "created_at": datetime.now(timezone.utc),
                }
            }
        },
    )

    return {
        "nonce": nonce,
        "algorithm": "RSA-SHA256",
        "key_bits": int(public_key["n"]).bit_length()
    }


@router.post("/rsa/challenge/verify")
def rsa_challenge_verify(
    data: RsaSignatureRequest,
    current_user: dict = Depends(get_current_user)
):
    """Vérifie la signature du défi : prouve la possession de la clé privée."""

    challenge = current_user.get("rsa_challenge")

    if not challenge:
        raise HTTPException(
            status_code=409,
            detail="Aucun défi en cours. Demandez d'abord un nonce."
        )

    challenge_created = challenge["created_at"]

    # PyMongo renvoie les dates en UTC naïf : on rattache le fuseau
    if challenge_created.tzinfo is None:
        challenge_created = challenge_created.replace(tzinfo=timezone.utc)

    age_seconds = (
        datetime.now(timezone.utc) - challenge_created
    ).total_seconds()

    if age_seconds > RSA_CHALLENGE_TTL_SECONDS:
        db.users.update_one(
            {"_id": current_user["_id"]},
            {"$unset": {"rsa_challenge": ""}},
        )

        raise HTTPException(
            status_code=401,
            detail="Défi expiré. Demandez un nouveau nonce."
        )

    stored_key = current_user["rsa_public"]

    public_key = {"n": int(stored_key["n"]), "e": int(stored_key["e"])}

    verified = rsa.verify(
        challenge["nonce"].encode("ascii"),
        data.signature,
        public_key,
    )

    # Le défi est à usage unique, qu'il soit validé ou non
    db.users.update_one(
        {"_id": current_user["_id"]},
        {"$unset": {"rsa_challenge": ""}},
    )

    if not verified:
        log_auth_event(
            str(current_user["_id"]),
            "rsa",
            False,
            "signature_invalide"
        )

        raise HTTPException(
            status_code=401,
            detail="Signature invalide : possession de la clé privée non prouvée."
        )

    log_auth_event(
        str(current_user["_id"]),
        "rsa",
        True,
        "defi_reponse_valide"
    )

    return {
        "message": "Défi-réponse RSA validé.",
        "verified": True
    }


@router.get("/history")
def get_history(current_user: dict = Depends(get_current_user)):
    """Historique des authentifications de l'utilisateur connecté."""

    return {
        "events": get_user_history(str(current_user["_id"]))
    }
