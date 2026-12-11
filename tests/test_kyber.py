from pqscan import kyber


def test_ring_wraps_with_a_sign_flip():
    # In Z_q[X]/(X^256 + 1), X^256 = -1, so X^255 * X = -1 = q - 1.
    x = [0] * 256
    x[1] = 1
    x255 = [0] * 256
    x255[255] = 1

    product = kyber.poly_mul(x255, x)

    assert product[0] == kyber.Q - 1
    assert all(c == 0 for c in product[1:])


def test_both_sides_derive_the_same_32_byte_key():
    for _ in range(5):
        public, secret = kyber.keygen()
        ciphertext, bob_key = kyber.encaps(public)

        alice_key = kyber.decaps(secret, ciphertext)

        assert alice_key == bob_key
        assert len(bob_key) == 32


def test_a_different_secret_key_gets_a_different_key():
    public, _ = kyber.keygen()
    _, wrong_secret = kyber.keygen()
    ciphertext, bob_key = kyber.encaps(public)

    assert kyber.decaps(wrong_secret, ciphertext) != bob_key


def test_demo_walks_through_and_reports_matching_keys(capsys):
    assert kyber.main([]) == 0

    out = capsys.readouterr().out
    assert "Keys match: yes" in out
    assert "TOY" in out
