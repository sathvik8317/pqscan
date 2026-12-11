from pqscan.cli import main


def test_summary_counts_each_algorithm_and_lists_file_and_line(make_tree, capsys):
    root = make_tree(
        {
            "a.go": (
                "k1, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
                "k2, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
            ),
            "b.go": "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n",
        }
    )

    code = main([str(root)])
    out = capsys.readouterr().out

    assert code == 0
    assert out.splitlines()[0] == "3 quantum-vulnerable uses: 2 RSA-2048, 1 ECDSA P-256"
    assert "a.go:2" in out
    assert "b.go:1" in out
    assert "ML-DSA-65" in out


def test_clean_repo_says_so(make_tree, capsys):
    root = make_tree({"a.py": "print('hello')\n"})

    assert main([str(root)]) == 0
    assert capsys.readouterr().out.strip() == "No quantum-vulnerable crypto found."


def test_missing_path_exits_2(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_findings_in_test_files_are_counted_and_listed_last(make_tree, capsys):
    root = make_tree(
        {
            "pkg/keys_test.go": "k, _ := rsa.GenerateKey(rand.Reader, 1024)\n",
            "testdata/gen.go": "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n",
            "app/main.go": "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n",
        }
    )

    main([str(root)])
    out = capsys.readouterr().out

    assert out.splitlines()[1] == "2 of them are in test files, listed last."
    assert out.index("app/main.go:1") < out.index("pkg/keys_test.go:1 (test)")
    assert "testdata/gen.go:1 (test)" in out
