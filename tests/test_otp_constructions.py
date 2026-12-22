"""Tests des constructions OTP RSA / ElGamal / Merkle-Hellman.

À exécuter depuis la racine du dépôt :
    .venv/bin/python -m pytest tests/test_otp_constructions.py -v
ou en autonome :
    .venv/bin/python tests/test_otp_constructions.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mobile.otp_engine import (
    generate_keys,
    generate_otp,
    validate_keys,
    verify_otp,
    counter_bits,
)
from mobile.verifier import verify_proof


ALGOS = ("RSA", "ELGAMAL", "KNAPSACK")
KEYS = {algo: generate_keys(algo) for algo in ALGOS}


# ----------------------------------------------------------------------
# 1. Génération des paramètres
# ----------------------------------------------------------------------

def test_generate_keys_valid():
    for algo in ALGOS:
        validate_keys(algo, KEYS[algo])


# ----------------------------------------------------------------------
# 2. Génération des codes : format et fenêtre de 30 s
# ----------------------------------------------------------------------

def test_otp_format_and_determinism():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=12345)
        assert len(result["otp"]) == 6, algo
        assert result["otp"].isdigit(), algo
        assert result["counter"] == 12345, algo
        assert 0 <= result["remaining_sec"] <= 30, algo
        assert result["elapsed_ms"] >= 0, algo
        assert result["proof"] is not None, algo
        # Même compteur -> même code (déterminisme, requis pour la
        # correspondance entre deux appareils).
        again = generate_otp(algo, KEYS[algo], t=12345)
        assert again["otp"] == result["otp"], algo


def test_otp_changes_between_windows():
    for algo in ALGOS:
        a = generate_otp(algo, KEYS[algo], t=100)["otp"]
        b = generate_otp(algo, KEYS[algo], t=101)["otp"]
        assert a != b, algo


# ----------------------------------------------------------------------
# 3. Vérification indépendante : code correct
# ----------------------------------------------------------------------

def test_verifier_accepts_correct_code():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        verdict = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500, t_server=500)
        assert verdict["valid"], (algo, verdict)
        assert verdict["reason"] == "OK", algo
        assert verdict["elapsed_ms"] >= 0, algo


# ----------------------------------------------------------------------
# 4. Code incorrect
# ----------------------------------------------------------------------

def test_verifier_rejects_wrong_code():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        wrong = "000000" if result["otp"] != "000000" else "000001"
        verdict = verify_proof(
            algo, KEYS[algo], result["proof"], wrong, 500, t_server=500)
        assert not verdict["valid"], algo
        assert verdict["reason"] == "CODE_MISMATCH", algo


def test_verifier_rejects_code_from_other_window():
    # Le code de la fenêtre 500 soumis avec la preuve de la fenêtre 501.
    for algo in ALGOS:
        proof = generate_otp(algo, KEYS[algo], t=501)["proof"]
        code = generate_otp(algo, KEYS[algo], t=500)["otp"]
        verdict = verify_proof(algo, KEYS[algo], proof, code, 501, t_server=501)
        assert not verdict["valid"], algo
        assert verdict["reason"] == "CODE_MISMATCH", algo


# ----------------------------------------------------------------------
# 5. Code expiré
# ----------------------------------------------------------------------

def test_verifier_rejects_expired_code():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        verdict = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500, t_server=503)
        assert not verdict["valid"], algo
        assert verdict["reason"] == "EXPIRED", algo


def test_verifier_tolerates_one_window_of_drift():
    # Dérive d'une fenêtre : t-1 et t+1 restent acceptés.
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        verdict = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500, t_server=501)
        assert verdict["valid"], algo


# ----------------------------------------------------------------------
# 6. Preuve invalide / altérée
# ----------------------------------------------------------------------

def test_verifier_rejects_tampered_proof():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        proof = result["proof"]
        if algo == "ELGAMAL":
            bad = (proof[0] + 1, proof[1])
        else:
            bad = proof + 1
        verdict = verify_proof(
            algo, KEYS[algo], bad, result["otp"], 500, t_server=500)
        assert not verdict["valid"], algo
        assert verdict["reason"] in ("INVALID_PROOF", "CODE_MISMATCH"), algo


def test_verifier_rejects_proof_from_another_counter():
    # Preuve valable pour t=500 présentée comme couvrant t=501.
    for algo in ALGOS:
        proof = generate_otp(algo, KEYS[algo], t=500)["proof"]
        code = generate_otp(algo, KEYS[algo], t=500)["otp"]
        verdict = verify_proof(algo, KEYS[algo], proof, code, 501, t_server=501)
        assert not verdict["valid"], algo


# ----------------------------------------------------------------------
# 7. Clés invalides
# ----------------------------------------------------------------------

def test_validate_keys_rejects_broken_params():
    # RSA : y remplacé par un entier incohérent.
    broken = dict(KEYS["RSA"])
    broken["d"] = 3
    try:
        validate_keys("RSA", broken)
        assert False, "RSA : clé privée invalide acceptée"
    except ValueError:
        pass

    # ElGamal : p != 2q+1
    broken = dict(KEYS["ELGAMAL"])
    broken["p"] = broken["p"] + 2
    try:
        validate_keys("ELGAMAL", broken)
        assert False, "ElGamal : p incohérent accepté"
    except ValueError:
        pass

    # Sac à dos : suite w non supercroissante.
    broken = {k: (list(v) if isinstance(v, list) else v)
              for k, v in KEYS["KNAPSACK"].items()}
    broken["w"][0], broken["w"][1] = broken["w"][1], broken["w"][0]
    try:
        validate_keys("KNAPSACK", broken)
        assert False, "Sac à dos : w non supercroissante acceptée"
    except ValueError:
        pass


def test_verifier_rejects_invalid_keys():
    for algo, field in (("RSA", "d"), ("ELGAMAL", "y"), ("KNAPSACK", "q")):
        broken = dict(KEYS[algo])
        if field == "q":
            broken["q"] = 4  # plus petit que somme(w) -> invalide
        elif field == "d":
            broken["d"] = 3
        else:
            broken["y"] = (broken["y"] + 1) % broken["p"]
        result = generate_otp(algo, KEYS[algo], t=500)
        verdict = verify_proof(
            algo, broken, result["proof"], result["otp"], 500, t_server=500)
        assert not verdict["valid"], algo
        assert verdict["reason"] == "INVALID_KEYS", algo


# ----------------------------------------------------------------------
# 8. Code déjà utilisé (anti-rejeu, si le vérificateur tient un journal)
# ----------------------------------------------------------------------

def test_verifier_rejects_replayed_code():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        used = set()
        first = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500,
            t_server=500, used_counters=used)
        assert first["valid"], algo
        used.add(500)
        replay = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500,
            t_server=500, used_counters=used)
        assert not replay["valid"], algo
        assert replay["reason"] == "REPLAYED", algo


# ----------------------------------------------------------------------
# 9. Bits du compteur (construction Merkle-Hellman)
# ----------------------------------------------------------------------

def test_counter_bits_layout():
    # t=1 sur 32 bits : poids fort en tête, bit n°31 allumé.
    assert counter_bits(1, 32) == [0] * 31 + [1]
    assert counter_bits(0xFFFFFFFF, 32) == [1] * 32
    assert counter_bits(0x80000000, 32) == [1] + [0] * 31


# ----------------------------------------------------------------------
# 10. Vérification par recalcul (voie secondaire) et cohérence
# ----------------------------------------------------------------------

def test_recalculate_path_agrees_with_proof_path():
    for algo in ALGOS:
        t = int(time.time() // 30)
        result = generate_otp(algo, KEYS[algo], t=t)
        recalc = verify_otp(algo, KEYS[algo], result["otp"], t_server=t)
        assert recalc["valid"], algo
        independent = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], t, t_server=t)
        assert independent["valid"], algo


def test_verification_is_fast():
    for algo in ALGOS:
        result = generate_otp(algo, KEYS[algo], t=500)
        verdict = verify_proof(
            algo, KEYS[algo], result["proof"], result["otp"], 500, t_server=500)
        assert verdict["elapsed_ms"] < 2000, (algo, verdict["elapsed_ms"])


# ----------------------------------------------------------------------
# Exécution autonome (sans pytest)
# ----------------------------------------------------------------------

def _main():
    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith("test_") and callable(obj)]
    failed = 0
    for name, test in tests:
        try:
            test()
            print(f"OK   {name}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {name}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests réussis.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
