import json

import pytest
from conftest import cert, ec_key, private_pem, rsa_key, ssh_pub
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqscan.cli import main


@pytest.fixture
def repo(make_tree):
    return make_tree(
        {
            "app/a.go": "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
            "app/b.go": (
                "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
                "s, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"
            ),
            "pkg/old_test.go": "k, _ := rsa.GenerateKey(rand.Reader, 1024)\n",
        }
    )


@pytest.fixture
def every_kind(make_tree):
    return make_tree(
        {
            "app/a.go": "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
            "certs/server.crt": cert(ec_key()).decode(),
            "deploy/id.key": private_pem(rsa_key()).decode(),
            "deploy/authorized_keys": ssh_pub(rsa_key(3072)) + "\n",
            "deploy/nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\n",
            "deploy/sshd_config": "KexAlgorithms curve25519-sha256\n",
        }
    )


def run(root, fmt, capsys):
    assert main([str(root), "--format", fmt]) == 0
    return json.loads(capsys.readouterr().out)


def test_json_has_summary_and_every_finding(repo, capsys):
    data = run(repo, "json", capsys)

    assert data["summary"] == {
        "total": 4,
        "in_tests": 1,
        "by_risk": {"critical": 1, "high": 2, "medium": 1},
        "by_algorithm": {"RSA-2048": 2, "ECDSA P-256": 1, "RSA-1024": 1},
    }
    first = data["findings"][0]
    assert set(first) == {
        "rule_id", "algorithm", "risk", "replacement", "path", "line", "snippet", "test",
    }
    assert [f["test"] for f in data["findings"]] == [False, False, False, True]


def test_cyclonedx_cbom_is_valid_against_the_1_6_schema(every_kind, capsys):
    bom = run(every_kind, "cyclonedx", capsys)

    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert error is None, getattr(error.data, "message", error)
    asset_types = sorted(c["cryptoProperties"]["assetType"] for c in bom["components"])
    assert asset_types == [
        "algorithm", "certificate", "protocol", "protocol",
        "related-crypto-material", "related-crypto-material",
    ]


def test_cyclonedx_groups_occurrences_and_marks_quantum_level_zero(repo, capsys):
    bom = run(repo, "cyclonedx", capsys)

    [rsa2048] = [c for c in bom["components"] if c["name"] == "RSA-2048"]
    assert rsa2048["evidence"]["occurrences"] == [
        {"location": "app/a.go", "line": 1},
        {"location": "app/b.go", "line": 1},
    ]
    algorithm = rsa2048["cryptoProperties"]["algorithmProperties"]
    assert algorithm["nistQuantumSecurityLevel"] == 0
    assert algorithm["parameterSetIdentifier"] == "2048"


def test_sarif_results_point_at_file_and_line_with_levels(repo, capsys):
    sarif = run(repo, "sarif", capsys)

    assert sarif["version"] == "2.1.0"
    [run_] = sarif["runs"]
    rules = {r["id"]: r for r in run_["tool"]["driver"]["rules"]}
    assert run_["tool"]["driver"]["name"] == "pqscan"
    assert all(float(r["properties"]["security-severity"]) > 0 for r in rules.values())

    results = {
        (r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         r["locations"][0]["physicalLocation"]["region"]["startLine"]): r
        for r in run_["results"]
    }
    assert set(results) == {("app/a.go", 1), ("app/b.go", 1), ("app/b.go", 2), ("pkg/old_test.go", 1)}
    assert all(r["ruleId"] in rules for r in run_["results"])
    assert results[("app/a.go", 1)]["level"] == "error"  # high
    assert results[("app/b.go", 2)]["level"] == "warning"  # medium
    assert results[("pkg/old_test.go", 1)]["level"] == "note"  # in a test file
    assert "RSA-2048" in results[("app/a.go", 1)]["message"]["text"]


def test_sarif_paths_start_from_the_current_folder_when_scanning_a_subfolder(
    repo, capsys, monkeypatch
):
    # GitHub code scanning wants paths from the repo root, so `pqscan src` must say src/...
    monkeypatch.chdir(repo)
    main(["app", "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)

    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in sarif["runs"][0]["results"]
    }
    assert uris == {"app/a.go", "app/b.go"}
