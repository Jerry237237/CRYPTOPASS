from fastapi import FastAPI, HTTPException

from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend.routes.users import router as users_router
from backend.routes.auth import router as auth_router
from backend.services.database import check_connection
from backend.services.rate_limiter import limiter


app = FastAPI(
    title="LARACRYPT API",
    description="API de gestion des comptes et de l'authentification LARACRYPT.",
    version="1.0.0"
)

# Configuration du Rate Limiting
app.state.limiter = limiter

# Gestion des dépassements de limite (HTTP 429)
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

# Enregistrement des routes
app.include_router(users_router)
app.include_router(auth_router)


@app.get("/")
def home():
    return {
        "message": "Bienvenue sur l'API LARACRYPT."
    }


@app.get("/health")
def health_check():

    if not check_connection():
        raise HTTPException(
            status_code=503,
            detail="La base de données est indisponible."
        )

    return {
        "status": "ok",
        "database": "connected"
    }