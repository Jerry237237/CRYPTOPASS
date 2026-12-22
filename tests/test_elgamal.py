"""Tests du module ElGamal (paramètres réduits pour la rapidité)."""

import pytest

from shared.crypto import elgamal


@pytest.fixture(scope="module")
def keypair_512():
    return elgamal.generate_keypair(bits=512)


def test_generation_parametres(keypair_512):
    p, q, g = keypair_512["p"], keypair_512["q"], keypair_512["g"]

    # p premier sûr : p = 2q + 1
    assert p == 2 * q + 1
    assert g != 1

    # g d'ordre q : g^q ≡ 1 (mod p)
    assert pow(g, q, p) == 1

    # y = g^x (mod p)
    assert pow(g, keypair_512["x"], p) == keypair_512["y"]


def test_chiffrement_dechiffrement_roundtrip(keypair_512):
    message = 98765432109876543210

    c1, c2 = elgamal.encrypt_int(message, keypair_512)

    # Le chiffrement est probabiliste : (c1, c2) double la taille
    assert 0 < c1 < keypair_512["p"]
    assert 0 < c2 < keypair_512["p"]

    assert elgamal.decrypt_int((c1, c2), keypair_512) == message


def test_chiffrement_probabiliste(keypair_512):
    message = 42

    ct1 = elgamal.encrypt_int(message, keypair_512)
    ct2 = elgamal.encrypt_int(message, keypair_512)

    # Deux chiffrements du même message donnent des chiffrés différents
    assert ct1 != ct2

    assert elgamal.decrypt_int(ct1, keypair_512) == message
    assert elgamal.decrypt_int(ct2, keypair_512) == message


def test_message_hors_domaine_refuse(keypair_512):
    too_big = keypair_512["q"] + 1

    with pytest.raises(ValueError):
        elgamal.encrypt_int(too_big, keypair_512)


def test_chiffrement_octets_roundtrip(keypair_512):
    secret = b"secret-totp-20-octets!!"  # 22 octets < 63 octets max

    ciphertext = elgamal.encrypt_bytes(secret, keypair_512)

    assert elgamal.decrypt_bytes(ciphertext, keypair_512, len(secret)) == secret


def test_octets_trop_longs_refuses():
    small = elgamal.generate_keypair(bits=512)
    too_long = b"x" * 100

    with pytest.raises(ValueError):
        elgamal.encrypt_bytes(too_long, small)


def test_signature_verification(keypair_512):
    data = b"message-a-signer-laracrypt"

    signature = elgamal.sign(data, keypair_512)

    assert elgamal.verify_signature(data, signature, keypair_512) is True


def test_signature_falsifiee_refusee(keypair_512):
    data = b"message-a-signer-laracrypt"
    other = b"message-a-signer-laracrypX"

    signature = elgamal.sign(data, keypair_512)

    assert elgamal.verify_signature(other, signature, keypair_512) is False
    assert elgamal.verify_signature(data, (signature[0] + 1, signature[1]), keypair_512) is False
    assert elgamal.verify_signature(data, (signature[0], signature[1] + 1), keypair_512) is False
    assert elgamal.verify_signature(data, (0, 0), keypair_512) is False


def test_mauvaise_cle_refusee():
    k1 = elgamal.generate_keypair(bits=512)
    k2 = elgamal.generate_keypair(bits=512)

    message = 123456789

    ciphertext = elgamal.encrypt_int(message, k1)

    assert elgamal.decrypt_int(ciphertext, k2) != message
