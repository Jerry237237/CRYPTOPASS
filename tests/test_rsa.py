"""Tests du module RSA (clés réduites pour la rapidité ; 4096 marqué slow)."""

import pytest

from shared.crypto import rsa


@pytest.fixture(scope="module")
def keypair_512():
    return rsa.generate_keypair(bits=512)


def test_generation_cles(keypair_512):
    assert keypair_512["n"].bit_length() == 512
    assert keypair_512["e"] == 65537

    # e*d ≡ 1 (mod phi)
    phi = (keypair_512["p"] - 1) * (keypair_512["q"] - 1)
    assert (keypair_512["e"] * keypair_512["d"]) % phi == 1


def test_chiffrement_dechiffrement_roundtrip(keypair_512):
    message = 12345678901234567890

    ciphertext = rsa.encrypt_int(message, keypair_512)
    assert ciphertext != message

    recovered = rsa.decrypt_int(ciphertext, keypair_512)
    assert recovered == message


def test_message_hors_domaine_refuse(keypair_512):
    too_big = keypair_512["n"] + 1

    with pytest.raises(ValueError):
        rsa.encrypt_int(too_big, keypair_512)

    with pytest.raises(ValueError):
        rsa.encrypt_int(-1, keypair_512)


def test_signature_verification(keypair_512):
    data = b"defi-laracrypt-4f8a2b"

    signature = rsa.sign(data, keypair_512)

    assert rsa.verify(data, signature, keypair_512) is True


def test_signature_falsifiee_refusee(keypair_512):
    data = b"defi-laracrypt-4f8a2b"
    other_data = b"defi-laracrypt-4f8a2c"

    signature = rsa.sign(data, keypair_512)

    # Message modifié
    assert rsa.verify(other_data, signature, keypair_512) is False

    # Signature modifiée
    assert rsa.verify(data, signature + 1, keypair_512) is False

    # Signature hors domaine
    assert rsa.verify(data, -5, keypair_512) is False
    assert rsa.verify(data, keypair_512["n"], keypair_512) is False


def test_mauvaise_cle_refusee():
    k1 = rsa.generate_keypair(bits=512)
    k2 = rsa.generate_keypair(bits=512)

    message = 42

    ciphertext = rsa.encrypt_int(message, k1)

    # Déchiffrer avec une autre clé donne un résultat faux, ou échoue
    # explicitement si le chiffré sort du domaine de la seconde clé.
    try:
        assert rsa.decrypt_int(ciphertext, k2) != message
    except ValueError:
        pass


def test_miller_rabin_composes():
    assert rsa.is_probable_prime(1) is False
    assert rsa.is_probable_prime(0) is False
    assert rsa.is_probable_prime(100) is False
    assert rsa.is_probable_prime(561) is False   # pseudo-premier de Carmichael
    assert rsa.is_probable_prime(7919) is True


@pytest.mark.slow
def test_cle_4096_bits_exigence_projet():
    """Exigence du projet : étude de RSA avec une clé de 4096 bits.

    Lancement manuel : pytest -m slow
    """

    keypair = rsa.generate_keypair(bits=4096)

    assert keypair["n"].bit_length() == 4096

    message = 98765432109876543210

    assert rsa.decrypt_int(rsa.encrypt_int(message, keypair), keypair) == message

    data = b"defi-rsa-4096"
    assert rsa.verify(data, rsa.sign(data, keypair), keypair) is True
