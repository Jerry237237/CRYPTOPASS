"""Stockage local de l'application — 100 % hors ligne.

SQLite embarquée, disponible sur Android comme sur ordinateur.

Deux tables :
  - users    : verrouillage local de l'application (AuthLock)
  - accounts : comptes 2FA enrôlés (service, algorithme, clés)
"""

import hashlib
import json
import os
import secrets
import sqlite3
import time

ALGORITHMS = ("RSA", "ELGAMAL", "KNAPSACK")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    salt          TEXT NOT NULL,
    created_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    service     TEXT NOT NULL,
    identifiant TEXT NOT NULL,
    algo        TEXT NOT NULL,
    keys        TEXT NOT NULL,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS security (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _hash_password(password: str, salt_hex: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000
    )
    return digest.hex()


class AppDatabase:
    """Base SQLite locale (fichier dans le dossier de données utilisateur)."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self):
        self._conn.close()

    # ------------------------------------------------------------------
    # Module 1 : AuthLock (verrouillage local)
    # ------------------------------------------------------------------

    def register_user(self, email: str, username: str, password: str):
        """Crée le compte de verrouillage local. Renvoie (ok, message)."""
        email = (email or "").strip()
        username = (username or "").strip()

        if not email or "@" not in email:
            return False, "Adresse e-mail invalide."
        if not username:
            return False, "Le nom d'utilisateur est requis."
        if len(password or "") < 4:
            return False, "Le mot de passe doit contenir au moins 4 caractères."

        salt = secrets.token_hex(16)
        try:
            self._conn.execute(
                "INSERT INTO users (email, username, password_hash, salt, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (email, username, _hash_password(password, salt), salt, time.time()),
            )
            self._conn.commit()
        except sqlite3.IntegrityError:
            return False, "E-mail ou nom d'utilisateur déjà utilisé."
        return True, "Compte créé avec succès."

    def verify_login(self, identifier: str, password: str):
        """Vérifie e-mail OU nom d'utilisateur + mot de passe.

        Renvoie (ok, user_dict_ou_None, message).
        """
        identifier = (identifier or "").strip()
        if identifier:
            row = self._conn.execute(
                "SELECT * FROM users WHERE email = ? OR username = ?",
                (identifier, identifier),
            ).fetchone()
        else:
            # Un seul profil local : l'identifiant devient facultatif.
            row = self._conn.execute("SELECT * FROM users").fetchone()

        if row is None:
            return False, None, "Aucun compte local avec cet identifiant."

        expected = row["password_hash"]
        given = _hash_password(password or "", row["salt"])

        if not secrets.compare_digest(expected, given):
            return False, None, "Mot de passe incorrect."

        return True, dict(row), "Connexion réussie."

    def has_users(self) -> bool:
        row = self._conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()
        return row["n"] > 0

    # ------------------------------------------------------------------
    # Données de sécurité locales (PIN), toujours hachées
    # ------------------------------------------------------------------

    def set_security(self, key: str, value: str):
        """Stocke une donnée sensible (PIN) hachée PBKDF2, jamais en clair."""
        salt = secrets.token_hex(16)
        stored = salt + "$" + _hash_password(value, salt)
        self._conn.execute(
            "INSERT INTO security (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, stored),
        )
        self._conn.commit()

    def check_security(self, key: str, value: str) -> bool:
        row = self._conn.execute(
            "SELECT value FROM security WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return False
        salt, expected = row["value"].split("$", 1)
        return secrets.compare_digest(_hash_password(value, salt), expected)

    def has_security(self, key: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM security WHERE key = ?", (key,)
        ).fetchone()
        return row is not None

    # ------------------------------------------------------------------
    # Module 2 : AuthenticatorVault (comptes 2FA)
    # ------------------------------------------------------------------

    def add_account(self, service: str, identifiant: str, algo: str, keys: dict):
        """Enrôle un compte 2FA avec son algorithme et ses clés de simulation."""
        service = (service or "").strip()
        identifiant = (identifiant or "").strip()

        if not service:
            return None, "Le nom du service est requis."
        if algo not in ALGORITHMS:
            return None, f"Algorithme inconnu : {algo}."

        cur = self._conn.execute(
            "INSERT INTO accounts (service, identifiant, algo, keys, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (service, identifiant, algo, json.dumps(keys), time.time()),
        )
        self._conn.commit()
        return cur.lastrowid, "Compte ajouté."

    def list_accounts(self):
        rows = self._conn.execute(
            "SELECT * FROM accounts ORDER BY service COLLATE NOCASE, id"
        ).fetchall()
        accounts = []
        for row in rows:
            account = dict(row)
            account["keys"] = json.loads(account["keys"])
            accounts.append(account)
        return accounts

    def get_account(self, account_id: int):
        row = self._conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (account_id,)
        ).fetchone()
        if row is None:
            return None
        account = dict(row)
        account["keys"] = json.loads(account["keys"])
        return account

    def delete_account(self, account_id: int):
        self._conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
        self._conn.commit()
