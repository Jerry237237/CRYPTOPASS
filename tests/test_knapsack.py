"""Tests du module sac à dos (Merkle-Hellman)."""

import pytest

from shared.crypto import knapsack


@pytest.fixture(scope="module")
def keypair_16():
    return knapsack.generate_keypair(length=16)


def test_suite_supercroissante(keypair_16):
    w = keypair_16["w"]

    running_sum = 0

    for value in w:
        assert value > running_sum
        running_sum += value


def test_module_et_public(keypair_16):
    q, r, b, w = keypair_16["q"], keypair_16["r"], keypair_16["b"], keypair_16["w"]

    # q > somme(w)
    assert q > sum(w)

    # r premier avec q
    from math import gcd
    assert gcd(r, q) == 1

    # b_i = r * w_i mod q
    for b_i, w_i in zip(b, w):
        assert b_i == (r * w_i) % q


def test_bloc_roundtrip(keypair_16):
    bits = [1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1]

    ciphertext = knapsack.encrypt_block(bits, keypair_16)

    assert knapsack.decrypt_block(ciphertext, keypair_16) == bits


def test_bloc_zero(keypair_16):
    bits = [0] * 16

    ciphertext = knapsack.encrypt_block(bits, keypair_16)

    assert ciphertext == 0
    assert knapsack.decrypt_block(ciphertext, keypair_16) == bits


def test_bloc_taille_invalide(keypair_16):
    with pytest.raises(ValueError):
        knapsack.encrypt_block([1, 0, 1], keypair_16)

    with pytest.raises(ValueError):
        knapsack.encrypt_block([1, 2, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1], keypair_16)


def test_octets_roundtrip(keypair_16):
    data = b"LARACRYPT-sac-a-dos"

    ciphertexts, useful_bits = knapsack.encrypt_bytes(data, keypair_16)

    assert len(ciphertexts) > 0

    assert knapsack.decrypt_bytes(ciphertexts, useful_bits, keypair_16) == data


def test_octets_terminant_par_zero(keypair_16):
    # Les octets finissant par des bits nuls doivent survivre au padding
    data = b"A\x00B\x00"

    ciphertexts, useful_bits = knapsack.encrypt_bytes(data, keypair_16)

    assert knapsack.decrypt_bytes(ciphertexts, useful_bits, keypair_16) == data


def test_mauvaise_cle_refusee(keypair_16):
    other = knapsack.generate_keypair(length=16)

    data = b"message-test"
    ciphertexts, useful_bits = knapsack.encrypt_bytes(data, keypair_16)

    # Avec une mauvaise clé, la résolution gloutonne laisse un reste non
    # nul : le déchiffrement échoue explicitement au lieu de renvoyer
    # des données erronées.
    with pytest.raises(ValueError):
        knapsack.decrypt_bytes(ciphertexts, useful_bits, other)


def test_chiffre_negatif_refuse(keypair_16):
    with pytest.raises(ValueError):
        knapsack.decrypt_block(-1, keypair_16)


def test_chiffre_superieur_a_q_valide(keypair_16):
    # La somme des éléments publics peut dépasser q : le déchiffrement
    # par réduction modulaire reste correct.
    bits = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]

    ciphertext = knapsack.encrypt_block(bits, keypair_16)

    assert knapsack.decrypt_block(ciphertext, keypair_16) == bits


def test_donnees_vides_refusees(keypair_16):
    with pytest.raises(ValueError):
        knapsack.encrypt_bytes(b"", keypair_16)
