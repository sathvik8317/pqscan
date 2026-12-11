import pytest

from pqscan.scanner import scan

NO_PQ_SSH = ("SSH key exchange (no PQ)", "high")
NO_PQ_TLS = ("TLS key exchange (no PQ)", "high")
OLD_TLS = ("TLS 1.0/1.1", "critical")


@pytest.mark.parametrize(
    ("filename", "line", "expected"),
    [
        # OpenSSH
        ("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", [NO_PQ_SSH]),
        ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", []),
        ("ssh_config", "KexAlgorithms sntrup761x25519-sha512@openssh.com", []),
        ("sshd_config", "KexAlgorithms -diffie-hellman-group14-sha256", []),  # edits the default
        # nginx
        ("nginx.conf", "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", [OLD_TLS]),
        ("nginx.conf", "    ssl_protocols TLSv1.2 TLSv1.3;", []),
        ("nginx.conf", "    # ssl_protocols TLSv1;", []),
        ("nginx.conf", "    ssl_ecdh_curve X25519:prime256v1;", [NO_PQ_TLS]),
        ("nginx.conf", "    ssl_ecdh_curve X25519MLKEM768:X25519;", []),
        ("nginx.conf", "    ssl_ecdh_curve auto;", []),
        # Apache
        ("ssl.conf", "SSLProtocol -all +TLSv1.1 +TLSv1.2", [OLD_TLS]),
        ("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", []),
        ("ssl.conf", "SSLOpenSSLConfCmd Groups X25519:secp256r1", [NO_PQ_TLS]),
    ],
)
def test_config_directives(make_tree, filename, line, expected):
    found = [(f.algorithm, f.risk) for f in scan(make_tree({filename: line + "\n"}))]

    assert found == expected
