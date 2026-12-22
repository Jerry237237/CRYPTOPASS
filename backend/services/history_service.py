"""Journal des authentifications (audit) côté serveur.

RÈGLE DE SÉCURITÉ : ne jamais enregistrer de mots de passe, secrets
TOTP, clés privées ou jetons. Seuls sont consignés : la méthode
d'authentification, le résultat, un libellé court et la date.

L'historique est consultable uniquement par son propriétaire
(route protégée par jeton).
"""

from datetime import datetime, timezone

from backend.services.database import db

MAX_HISTORY_PER_USER = 50


def log_auth_event(user_id: str, method: str, success: bool, detail: str = ""):
    """Consigne une tentative d'authentification."""

    db.auth_logs.insert_one({
        "user_id": user_id,
        "method": method,
        "success": bool(success),
        "detail": detail,
        "created_at": datetime.now(timezone.utc),
    })

    # Purge : on ne conserve que les MAX_HISTORY_PER_USER événements
    # les plus récents de cet utilisateur
    old_ids = [
        doc["_id"]
        for doc in db.auth_logs.find({"user_id": user_id})
        .sort("created_at", -1)
        .skip(MAX_HISTORY_PER_USER)
    ]

    if old_ids:
        db.auth_logs.delete_many({"_id": {"$in": old_ids}})


def get_user_history(user_id: str, limit: int = 20) -> list:
    """Renvoie les événements les plus récents d'un utilisateur."""

    cursor = (
        db.auth_logs
        .find({"user_id": user_id})
        .sort("created_at", -1)
        .limit(limit)
    )

    return [
        {
            "method": doc["method"],
            "success": doc["success"],
            "detail": doc.get("detail", ""),
            "date": doc["created_at"].isoformat(),
        }
        for doc in cursor
    ]
