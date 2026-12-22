"""Tests du module TOTP contre les vecteurs de test officiels de la RFC 6238.

Secret de référence de la RFC (20 octets ASCII) : "12345678901234567890"
Les codes attendus sont ceux de la colonne SHA-1 (8 chiffres) du tableau
de la section B de la RFC 6238.
"""

import pytest

from shared.totp import hotp, verify, find_matching_counter, provisioning_uri


SECRET_RFC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

VECTEURS_RFC_6238_SHA1 = [
    (59,          "94287082"),
    (1111111109,  "07081804"),
    (1111111111,  "14050471"),
    (1234567890,  "89005924"),
    (2000000000,  "69279037"),
    (20000000000, "65353130"),
]


@pytest.mark.parametrize("timestamp, code_attendu", VECTEURS_RFC_6238_SHA1)
def test_vecteurs_officiels_rfc_6238(timestamp, code_attendu):
    assert hotp(SECRET_RFC, timestamp // 30, digits=8) == code_attendu


def test_code_6_chiffres_est_sur_la_periode_courante():
    code = hotp(SECRET_RFC, 59 // 30, digits=6)
    assert len(code) == 6
    assert code.isdigit()


def test_verification_code_valide():
    code = hotp(SECRET_RFC, 59 // 30, digits=6)
    assert verify(SECRET_RFC, code, timestamp=59 + 15, digits=6)


def test_verification_code_invalide():
    assert verify(SECRET_RFC, "000000", timestamp=59, digits=6) is False


def test_verification_rejette_format_invalide():
    assert find_matching_counter(SECRET_RFC, "12a456", timestamp=59) is None
    assert find_matching_counter(SECRET_RFC, "12345", timestamp=59) is None


def test_fenetre_de_duree_accepte_la_periode_precedente():
    # Compteur de base 10 (t = 300..329). Code généré pour T-1,
    # vérifié 20 secondes après le début de la période T.
    code_periode_precedente = hotp(SECRET_RFC, 9, digits=6)
    assert verify(SECRET_RFC, code_periode_precedente, timestamp=320, digits=6)


def test_fenetre_de_duree_rejette_au_dela():
    # Code de la période T-2 : hors fenêtre ±1
    code_trop_ancien = hotp(SECRET_RFC, 8, digits=6)
    assert not verify(SECRET_RFC, code_trop_ancien, timestamp=320, digits=6)


def test_uri_provisionnement():
    uri = provisioning_uri(SECRET_RFC, "lara@example.com", "LARACRYPT")

    # Le label est encodé en pourcentage (forme valide de la spécification)
    assert uri.startswith("otpauth://totp/LARACRYPT%3Alara%40example.com?")
    assert f"secret={SECRET_RFC}" in uri
    assert "issuer=LARACRYPT" in uri
    assert "digits=6" in uri
    assert "period=30" in uri
