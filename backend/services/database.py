import os

from dotenv import load_dotenv
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import PyMongoError

load_dotenv()


# Configuration de MongoDB
MONGODB_URI = os.getenv(
    "MONGODB_URI",
    "mongodb://127.0.0.1:27017"
)

DATABASE_NAME = os.getenv(
    "MONGODB_DATABASE",
    "laracrypt_db"
)


# Connexion au serveur MongoDB
client = MongoClient(
    MONGODB_URI,
    serverSelectionTimeoutMS=5000
)

# Sélection de notre base
db = client[DATABASE_NAME]


# Vérifier que MongoDB répond
def check_connection():
    try:
        client.admin.command("ping")
        print("Connexion à MongoDB réussie !")
        return True

    except PyMongoError as error:
        print(f"Erreur de connexion à MongoDB : {error}")
        return False


# Préparer les index de nos collections
def create_indexes():

    # Comptes : empêcher les doublons
    db.users.create_index(
        [("username_normalized", ASCENDING)],
        unique=True,
        name="unique_username"
    )

    db.users.create_index(
        [("email_normalized", ASCENDING)],
        unique=True,
        name="unique_email"
    )

    # Appareils associés aux utilisateurs
    db.devices.create_index(
        [("user_id", ASCENDING)],
        name="devices_by_user"
    )

    # Authentificateurs associés aux utilisateurs
    db.authenticators.create_index(
        [("user_id", ASCENDING)],
        name="authenticators_by_user"
    )

    # Supprimer automatiquement les défis expirés
    db.challenges.create_index(
        [("expires_at", ASCENDING)],
        expireAfterSeconds=0,
        name="expire_old_challenges"
    )

    # Consulter rapidement l'historique d'un utilisateur
    db.audit_logs.create_index(
        [
            ("user_id", ASCENDING),
            ("created_at", DESCENDING)
        ],
        name="user_audit_history"
    )

    print("Index de la base de données créés !")


if __name__ == "__main__":
    if check_connection():
        create_indexes()
        print(f"Base préparée : {DATABASE_NAME}")

    client.close()