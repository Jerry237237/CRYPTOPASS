"""Vérificateur indépendant — contrôle d'un code OTP par sa preuve.

Ce module simule le « serveur de vérification » du cahier des charges
(section 10) sans réseau : il ne régénère jamais le code avec la clé
privée. Il contrôle la preuve cryptographique produite à la génération
par la voie publique de chaque cryptosystème :

  - RSA       : vérification de signature s^e ≡ H(t) (mod n),
                avec la clé publique (n, e) seulement ;
  - ELGAMAL   : vérification de signature g^h ≡ y^r · r^s (mod p),
                avec la clé publique (p, q, g, y) seulement ;
  - KNAPSACK  : déchiffrement du sac à dos c' = c · r⁻¹ (mod q) puis
                résolution gloutonne de la suite supercroissante w,
                avec les paramètres privés (w, q, r) seulement — les
                bits retrouvés doivent égaux les bits du compteur.

Le code soumis doit en outre correspondre à la réduction de la preuve
modulo 10^6, et le compteur revendiqué doit être frais (fenêtre
t-1 / t / t+1 autour de l'horloge du vérificateur).

Scénarios couverts (codes de motif traduisibles par l'interface) :
  OK, CODE_MISMATCH, EXPIRED, INVALID_PROOF, INVALID_PARAMS,
  INVALID_KEYS, REPLAYED.
"""

import time

from shared.crypto import rsa as rsa_crypto
from shared.crypto import elgamal as elgamal_crypto
from shared.crypto import knapsack as knapsack_crypto
from mobile.otp_engine import (
    ALGORITHMS,
    DIGITS,
    _MODULUS,
    _counter_bytes,
    _digest_int,
    counter_bits,
    remaining_seconds,
    time_counter,
    validate_keys,
)

WINDOW_SECONDS = 30


def _fail(reason: str, algo: str, t_claimed: int, start: float, detail: str = "") -> dict:
    return {
        "valid": False,
        "reason": reason,
        "algo": algo,
        "counter": t_claimed,
        "remaining_sec": remaining_seconds(),
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        "detail": detail,
    }


def _crypto_check(algo: str, keys: dict, proof, t_claimed: int):
    """Contrôle cryptographique de la preuve. Renvoie (ok, dérivation)."""
    message = _counter_bytes(t_claimed)

    if algo == "RSA":
        # Voie publique : signature contrôlée avec (n, e) uniquement.
        public = {"n": keys["n"], "e": keys["e"]}
        if not rsa_crypto.verify(message, proof, public):
            return False, None
        # Réduction du code : s mod 10^6
        return True, proof % _MODULUS

    if algo == "ELGAMAL":
        if not (isinstance(proof, (tuple, list)) and len(proof) == 2):
            return False, None
        r, s = int(proof[0]), int(proof[1])
        public = {"p": keys["p"], "q": keys["q"], "g": keys["g"], "y": keys["y"]}
        if not elgamal_crypto.verify_signature(message, (r, s), public):
            return False, None
        # Réduction du code : (r + s) mod 10^6
        return True, (r + s) % _MODULUS

    # KNAPSACK — déchiffrement puis comparaison des bits du compteur.
    if not isinstance(proof, int):
        return False, None
    try:
        bits = knapsack_crypto.decrypt_block(proof, keys)
    except (ValueError, ZeroDivisionError, KeyError):
        return False, None
    if bits != counter_bits(t_claimed, len(keys["b"])):
        return False, None
    # Réduction du code : c mod 10^6
    return True, proof % _MODULUS


def verify_proof(algo: str, keys: dict, proof, submitted: str, t_claimed: int,
                 t_server: int = None, used_counters=None) -> dict:
    """Vérifie un code soumis à partir de sa preuve cryptographique.

    algo          : "RSA", "ELGAMAL" ou "KNAPSACK"
    keys          : paramètres du compte (clé privée de simulation incluse,
                    nécessaire uniquement pour déchiffrer le sac à dos)
    proof         : signature RSA (int), signature ElGamal (r, s) ou
                    chiffré Merkle-Hellman (int) produit par generate_otp
    submitted     : code à 6 chiffres soumis, sous forme de chaîne
    t_claimed     : compteur de la fenêtre revendiquée par le code
    t_server      : compteur courant du vérificateur (défaut : horloge)
    used_counters : itérable optionnel des compteurs déjà consommés ;
                    si fourni, un code rejoué est refusé (REPLAYED).
    """
    if t_server is None:
        t_server = time_counter()
    start = time.perf_counter()

    # 1. Algorithme et paramètres
    if algo not in ALGORITHMS:
        return _fail("INVALID_PARAMS", algo, t_claimed, start,
                     f"Algorithme inconnu : {algo}")
    try:
        validate_keys(algo, keys)
    except ValueError as exc:
        return _fail("INVALID_KEYS", algo, t_claimed, start, str(exc))

    # 2. Forme de la soumission
    if not (isinstance(submitted, str) and submitted.strip().isdigit()
            and len(submitted.strip()) == DIGITS):
        return _fail("CODE_MISMATCH", algo, t_claimed, start,
                     "Le code soumis doit être une chaîne de 6 chiffres.")
    submitted = submitted.strip()

    # 3. Forme de la preuve
    if algo == "RSA":
        proof_ok = isinstance(proof, int) and not isinstance(proof, bool)
    elif algo == "ELGAMAL":
        proof_ok = (isinstance(proof, (tuple, list)) and len(proof) == 2
                    and all(isinstance(v, int) and not isinstance(v, bool)
                            for v in proof))
    else:
        proof_ok = isinstance(proof, int) and not isinstance(proof, bool)
    if not proof_ok:
        return _fail("INVALID_PROOF", algo, t_claimed, start,
                     "Preuve absente ou de format invalide.")

    # 4. Contrôle cryptographique par la voie publique
    try:
        ok, derived_code = _crypto_check(algo, keys, proof, t_claimed)
    except (ValueError, KeyError, ZeroDivisionError) as exc:
        return _fail("INVALID_PROOF", algo, t_claimed, start, str(exc))
    if not ok:
        return _fail("INVALID_PROOF", algo, t_claimed, start,
                     "La preuve ne passe pas la vérification "
                     "cryptographique pour ce compteur.")

    # 5. Le code soumis doit être la réduction de la preuve
    if str(derived_code).zfill(DIGITS) != submitted:
        return _fail("CODE_MISMATCH", algo, t_claimed, start,
                     "Le code soumis ne correspond pas à la preuve vérifiée.")

    # 6. Fraîcheur du compteur (t-1 / t / t+1)
    drift = t_claimed - t_server
    if abs(drift) > 1:
        return _fail("EXPIRED", algo, t_claimed, start,
                     f"Compteur expiré : dérive de {drift} fenêtre(s).")

    # 7. Anti-rejeu (si le vérificateur tient un journal des compteurs)
    if used_counters is not None and t_claimed in used_counters:
        return _fail("REPLAYED", algo, t_claimed, start,
                     "Ce compteur a déjà été consommé.")

    return {
        "valid": True,
        "reason": "OK",
        "algo": algo,
        "counter": t_claimed,
        "remaining_sec": remaining_seconds(),
        "elapsed_ms": round((time.perf_counter() - start) * 1000.0, 3),
        "detail": f"Preuve vérifiée ({algo}), code dérivé conforme, "
                  f"compteur frais (dérive {drift:+d}).",
    }
