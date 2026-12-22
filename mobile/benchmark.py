"""Comparaison des temps d'exécution des trois algorithmes LARACRYPT.

Mesure, pour RSA, ElGamal et Merkle-Hellman :

  - le temps de génération des clés (une exécution) ;
  - le temps moyen de génération d'un code OTP (N fenêtres) ;
  - le temps moyen de vérification indépendante d'un code (N preuves).

Module volontairement indépendant de Kivy : testable en ligne de
commande et réutilisé par l'écran « Algorithmes » de l'application.
"""

import statistics
import time

from mobile.otp_engine import (
    ALGORITHMS,
    generate_keys,
    generate_otp,
)
from mobile.verifier import verify_proof

BASE_COUNTER = 1_000_000  # compteur de référence pour les mesures


def benchmark_algo(algo: str, iterations: int = 10) -> dict:
    """Mesure les trois temps caractéristiques d'un algorithme."""
    if algo not in ALGORITHMS:
        raise ValueError(f"Algorithme inconnu : {algo}")
    if iterations < 1:
        raise ValueError("iterations doit être >= 1")

    start = time.perf_counter()
    keys = generate_keys(algo)
    keygen_ms = (time.perf_counter() - start) * 1000.0

    gen_times = []
    results = []
    for index in range(iterations):
        counter = BASE_COUNTER + index
        start = time.perf_counter()
        result = generate_otp(algo, keys, t=counter)
        gen_times.append((time.perf_counter() - start) * 1000.0)
        results.append(result)

    verify_times = []
    for index, result in enumerate(results):
        counter = BASE_COUNTER + index
        start = time.perf_counter()
        verdict = verify_proof(algo, keys, result["proof"], result["otp"],
                               counter, t_server=counter)
        verify_times.append((time.perf_counter() - start) * 1000.0)
        if not verdict["valid"]:
            raise RuntimeError(
                f"Vérification échouée pendant le benchmark {algo} : "
                f"{verdict['reason']}")

    return {
        "algo": algo,
        "iterations": iterations,
        "keygen_ms": round(keygen_ms, 3),
        "gen_avg_ms": round(statistics.fmean(gen_times), 3),
        "gen_min_ms": round(min(gen_times), 3),
        "gen_max_ms": round(max(gen_times), 3),
        "verify_avg_ms": round(statistics.fmean(verify_times), 3),
        "verify_min_ms": round(min(verify_times), 3),
        "verify_max_ms": round(max(verify_times), 3),
    }


def run_all(iterations: int = 10, algos=None) -> list:
    """Benchmark complet ; renvoie les résultats triés par temps de code."""
    algos = list(algos) if algos is not None else list(ALGORITHMS)
    results = [benchmark_algo(algo, iterations) for algo in algos]
    results.sort(key=lambda item: item["gen_avg_ms"])
    return results


if __name__ == "__main__":
    import json
    import sys

    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    for row in run_all(iterations=iterations):
        print(json.dumps(row))
