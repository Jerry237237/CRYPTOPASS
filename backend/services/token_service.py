import os
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv


load_dotenv()

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")

if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY est introuvable dans .env")

JWT_ALGORITHM = "HS256"
TOKEN_DURATION_MINUTES = 30
PREAUTH_DURATION_MINUTES = 5


def create_access_token(user_id: str):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": user_id,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_DURATION_MINUTES)
    }

    return jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )


def verify_access_token(token: str):
    try:
        return jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

    except jwt.InvalidTokenError:
        return None


def create_preauth_token(user_id: str):
    """Jeton transitoire délivré après vérification du mot de passe,
    lorsque la double authentification est activée.

    Sa portée (scope "2fa") le rend inutilisable comme jeton de session :
    il ne permet que de soumettre un code OTP pendant 5 minutes.
    """

    now = datetime.now(timezone.utc)

    payload = {
        "sub": user_id,
        "scope": "2fa",
        "iat": now,
        "exp": now + timedelta(minutes=PREAUTH_DURATION_MINUTES)
    }

    return jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )


def verify_preauth_token(token: str):
    """Vérifie un jeton de pré-authentification. Renvoie son payload
    si le jeton est valide ET porte la portée "2fa", sinon None.
    """

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

    except jwt.InvalidTokenError:
        return None

    if payload.get("scope") != "2fa":
        return None

    return payload