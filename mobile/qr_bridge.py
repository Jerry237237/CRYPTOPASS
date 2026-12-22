"""Pont QR — génération et lecture des codes d'enrôlement.

Génération : images PNG via `qrcode` + `pypng` (100 % Python, aucune
dépendance native). Lecture : pyzbar si un décodeur est disponible ;
sinon l'application bascule sur la saisie manuelle de la clé, chemin
de repli garanti sur Android.

Charge utile (JSON) :
  {"v": 1, "service": "...", "identifiant": "...", "algo": "RSA",
   "keys": {…clés de simulation…}}
"""

import json
import os

PAYLOAD_VERSION = 1


# ----------------------------------------------------------------------
# Génération
# ----------------------------------------------------------------------

def encode_payload_png(payload: dict, out_path: str) -> str:
    """Écrit le code QR du payload dans out_path (PNG). Renvoie le chemin."""
    from qrcode.main import QRCode
    from qrcode.constants import ERROR_CORRECT_M

    try:
        from qrcode.image.pypng import PymPNGImage
        image_factory = PymPNGImage
    except ImportError:
        image_factory = None

    qr = QRCode(error_correction=ERROR_CORRECT_M, border=3, box_size=8)
    qr.add_data(json.dumps(payload, separators=(",", ":")))
    qr.make(fit=True)

    if image_factory is not None:
        image = qr.make_image(image_factory=image_factory)
        image.save(out_path)
    else:
        # Dernier recours : qrcode écrit alors un PNG via PIL si présent.
        image = qr.make_image()
        image.save(out_path)

    return out_path


def build_enrollment_payload(service: str, identifiant: str, algo: str,
                             keys: dict) -> dict:
    return {
        "v": PAYLOAD_VERSION,
        "service": service,
        "identifiant": identifiant,
        "algo": algo,
        "keys": keys,
    }


# ----------------------------------------------------------------------
# Lecture
# ----------------------------------------------------------------------

def has_decoder() -> bool:
    """True si pyzbar est utilisable sur la plateforme courante."""
    try:
        import pyzbar.pyzbar  # noqa: F401
        return True
    except Exception:
        return False


def decode_image_file(image_path: str):
    """Décode un QR depuis un fichier image. Renvoie le payload ou None."""
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode
    except Exception:
        return None

    try:
        with Image.open(image_path) as image:
            results = decode(image.convert("RGB"))
    except Exception:
        return None

    for result in results:
        payload = parse_payload(result.data)
        if payload is not None:
            return payload
    return None


def parse_payload(raw) -> dict:
    """Valide et renvoie le payload JSON d'enrôlement, sinon None."""
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        payload = json.loads(raw)
    except Exception:
        return None

    if not isinstance(payload, dict):
        return None
    if payload.get("v") != PAYLOAD_VERSION:
        return None
    if not payload.get("service"):
        return None
    if payload.get("algo") not in ("RSA", "ELGAMAL", "KNAPSACK"):
        return None
    if not isinstance(payload.get("keys"), dict):
        return None

    return payload


def safe_filename(service: str) -> str:
    keep = [c if c.isalnum() or c in "-_" else "_" for c in service]
    return "".join(keep) or "compte"
