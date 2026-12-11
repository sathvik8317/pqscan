from cryptography.hazmat.primitives import serialization
from conftest import cert, ec_key, ed_key, private_pem, rsa_key, ssh_pub

from pqscan.scanner import scan


def test_rsa_certificate_in_pem_is_found_on_its_begin_line(make_tree):
    pem = cert(rsa_key(2048)).decode()
    root = make_tree({"certs/server.crt": "# server cert\n" + pem})

    [finding] = scan(root)

    assert (finding.algorithm, finding.risk) == ("RSA-2048 certificate", "medium")
    assert (finding.path, finding.line) == ("certs/server.crt", 2)
    assert "CN=example.test" in finding.snippet
    assert "ML-DSA" in finding.replacement


def test_ec_and_ed25519_certificates_get_curve_labels(make_tree):
    root = make_tree(
        {"a.pem": cert(ec_key()).decode(), "b.pem": cert(ed_key()).decode()}
    )

    labels = sorted(f.algorithm for f in scan(root))

    assert labels == ["ECDSA P-256 certificate", "Ed25519 certificate"]


def test_rsa_1024_certificate_is_critical(make_tree):
    [finding] = scan(make_tree({"old.pem": cert(rsa_key(1024)).decode()}))

    assert (finding.algorithm, finding.risk) == ("RSA-1024 certificate", "critical")


def test_binary_der_certificate_is_read(make_binary):
    root = make_binary("server.der", cert(ec_key(), serialization.Encoding.DER))

    [finding] = scan(root)

    assert finding.algorithm == "ECDSA P-256 certificate"


def test_private_key_reports_type_and_size_but_never_key_material(make_tree):
    pem = private_pem(rsa_key(2048)).decode()
    root = make_tree({"deploy/id.key": pem})

    [finding] = scan(root)

    assert (finding.algorithm, finding.risk) == ("RSA-2048 private key", "high")
    assert finding.snippet == "-----BEGIN RSA PRIVATE KEY-----"
    assert "out of the repo" in finding.replacement


def test_pkcs8_ec_and_openssh_ed25519_private_keys(make_tree):
    openssh = ed_key().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    root = make_tree({"ec.pem": private_pem(ec_key()).decode(), "id_ed25519": openssh.decode()})

    found = sorted((f.algorithm, f.risk) for f in scan(root))

    assert found == [("ECC P-256 private key", "high"), ("Ed25519 private key", "medium")]


def test_encrypted_private_key_is_reported_without_a_size(make_tree):
    encrypted = rsa_key(2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"hunter2"),
    )

    [finding] = scan(make_tree({"secret.pem": encrypted.decode()}))

    assert (finding.algorithm, finding.risk) == ("encrypted private key", "high")


def test_ssh_public_keys_get_type_and_rsa_size(make_tree):
    root = make_tree(
        {".ssh/authorized_keys": ssh_pub(rsa_key(3072)) + "\n" + ssh_pub(ed_key()) + "\n"}
    )

    found = sorted((f.algorithm, f.risk, f.line) for f in scan(root))

    assert found == [("SSH Ed25519", "medium", 2), ("SSH RSA-3072", "medium", 1)]


def test_ssh_snippet_shortens_the_key_blob_and_keeps_the_comment(make_tree):
    line = ssh_pub(ed_key(), comment="ci@build")

    [finding] = scan(make_tree({"id_ed25519.pub": line + "\n"}))

    assert finding.snippet.startswith("ssh-ed25519 AAAA")
    assert finding.snippet.endswith("ci@build")
    assert len(finding.snippet) < 40


def test_known_hosts_and_old_key_types(make_tree):
    root = make_tree(
        {
            "known_hosts": (
                "git.example.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=\n"
                "old.example.com ssh-dss AAAAB3NzaC1kc3M=\n"
            )
        }
    )

    found = sorted((f.algorithm, f.risk) for f in scan(root))

    assert found == [("SSH DSA", "critical"), ("SSH ECDSA P-256", "medium")]
