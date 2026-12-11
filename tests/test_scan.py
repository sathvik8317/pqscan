import pytest

from pqscan.scanner import is_test_path, scan


def test_python_rsa_2048_keygen_is_found_with_file_and_line(make_tree):
    root = make_tree(
        {
            "app/keys.py": (
                "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                "\n"
                "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            )
        }
    )

    [finding] = scan(root)

    assert finding.algorithm == "RSA-2048"
    assert finding.path == "app/keys.py"
    assert finding.line == 3
    assert finding.risk == "high"
    assert "ML-KEM" in finding.replacement


@pytest.mark.parametrize(
    ("filename", "code", "algorithm", "risk"),
    [
        # Python: cryptography and pycryptodome
        ("a.py", "key = RSA.generate(1024)", "RSA-1024", "critical"),
        ("a.py", "k = ec.generate_private_key(ec.SECP256R1())", "ECC P-256", "high"),
        ("a.py", "sig = key.sign(data, ec.ECDSA(hashes.SHA256()))", "ECDSA", "medium"),
        ("a.py", "shared = key.exchange(ec.ECDH(), peer)", "ECDH", "high"),
        ("a.py", "k = Ed25519PrivateKey.generate()", "Ed25519", "medium"),
        ("a.py", "k = X25519PrivateKey.generate()", "X25519", "high"),
        # Java
        ("A.java", 'KeyPairGenerator.getInstance("RSA");', "RSA", "high"),
        ('A.java', 'KeyPairGenerator.getInstance("EC");', "ECC", "high"),
        ("A.java", 'Signature.getInstance("SHA256withECDSA");', "ECDSA", "medium"),
        ("A.java", 'Signature.getInstance("SHA256withRSA");', "RSA signature", "medium"),
        ("A.java", 'KeyAgreement.getInstance("ECDH");', "ECDH", "high"),
        # Go
        ("a.go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)", "RSA-2048", "high"),
        ("a.go", "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "ECDSA P-256", "medium"),
        ("a.go", "k, _ := ecdh.P384().GenerateKey(rand.Reader)", "ECDH P-384", "high"),
        ("a.go", "k, _ := ecdh.X25519().GenerateKey(rand.Reader)", "X25519", "high"),
        ("a.go", "pub, priv, _ := ed25519.GenerateKey(rand.Reader)", "Ed25519", "medium"),
        # Node
        ("a.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 })", "RSA-4096", "high"),
        ("a.ts", "generateKeyPair('ec', { namedCurve: 'prime256v1' }, cb)", "ECC P-256", "high"),
        ("a.js", "const dh = crypto.createECDH('secp256k1')", "ECDH secp256k1", "high"),
        # JWT signing algorithms
        ("a.js", "jwt.sign(payload, key, { algorithm: 'RS256' })", "JWT RS256", "medium"),
        ("a.py", 'jwt.encode(claims, key, algorithm="ES256")', "JWT ES256", "medium"),
    ],
)
def test_each_language_pattern_gets_label_and_risk(make_tree, filename, code, algorithm, risk):
    [finding] = scan(make_tree({filename: code + "\n"}))

    assert (finding.algorithm, finding.risk) == (algorithm, risk)


def test_commented_out_crypto_is_ignored(make_tree):
    root = make_tree(
        {
            "a.py": "# key = RSA.generate(2048)\n",
            "b.go": "// k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
        }
    )

    assert scan(root) == []


def test_non_source_files_and_safe_crypto_are_not_flagged(make_tree):
    root = make_tree(
        {
            "README.md": "We used to call RSA.generate(2048) here.\n",
            "sym.py": "cipher = AES.new(key, AES.MODE_GCM)\nh = hashlib.sha256(data)\n",
        }
    )

    assert scan(root) == []


def test_pattern_inside_a_longer_name_is_not_flagged(make_tree):
    root = make_tree({"a.py": "x = spec.ECDSA(curve)\ny = myRSA.generate(2048)\n"})

    assert scan(root) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("pkg/keys_test.go", True),
        ("tests/test_auth.py", True),
        ("src/auth_test.py", True),
        ("lib/http/testdata/client.key", True),
        ("fstest/testserver/init.d/sftp", True),
        ("web/__tests__/jwt.js", True),
        ("web/src/jwt.spec.ts", True),
        ("src/test/java/KeysTest.java", True),
        ("app/main.go", False),
        ("app/latest/keys.py", False),
        ("app/contest.py", False),
        ("examples/vulnerable-app/keys.py", False),
    ],
)
def test_is_test_path(path, expected):
    assert is_test_path(path) is expected


def test_inline_pqscan_ignore_comment_suppresses_a_line(make_tree):
    root = make_tree(
        {
            "a.go": "k, _ := rsa.GenerateKey(rand.Reader, 2048) // pqscan: ignore\n",
            "nginx.conf": "ssl_protocols TLSv1 TLSv1.2; # pqscan: ignore\n",
            "b.go": "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
        }
    )

    assert [f.path for f in scan(root)] == ["b.go"]
