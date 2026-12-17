from pwaudit.dictionary import hash_ntlm_bytes, hash_sha1_bytes, build_targets, read_wordlist, crack, apply_results
import pytest

from pwaudit.loader import HashRecord, Algorithm

def test_hash_ntlm():
    assert hash_ntlm_bytes(b"password") == "8846f7eaee8fb117ad06bdd830b7586c"

def test_hash_sha1():
    assert hash_sha1_bytes(b"password") == "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"

@pytest.mark.parametrize(("records", "expected_sha1", "expected_ntlm"), [
    ([HashRecord(1, "User", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1),
      HashRecord(2, None, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1),
      HashRecord(3, None, "8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM)],
     {"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"},
     {"8846f7eaee8fb117ad06bdd830b7586c"})
])
def test_build_targets(records, expected_sha1, expected_ntlm):
    sha1_targets, ntlm_targets = build_targets(records)
    assert sha1_targets == expected_sha1
    assert ntlm_targets == expected_ntlm

def test_read_wordlist(tmp_path):
    plik = tmp_path / "dane.txt"
    plik.write_bytes(b"password\n"
                    b"\n"
                    b"PassWord\n"
                    b"P@SsW0Rd\n")
    assert list(read_wordlist(plik)) == [b"password", b"PassWord", b"P@SsW0Rd"]


@pytest.mark.parametrize(("records", "expected"), [
    ([HashRecord(1, "User", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1),
      HashRecord(2, None, "f10e2821bbbea527ea02200352313bc059445190", Algorithm.SHA1),
      HashRecord(3, None, "8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM)],
     {"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8": "password",
      "8846f7eaee8fb117ad06bdd830b7586c": "password"})
])
def test_crack(tmp_path, records, expected):
    plik = tmp_path / "dane.txt"
    plik.write_bytes(b"password\n"
                    b"\n"
                    b"PassWord\n"
                    b"P@SsW0Rd\n")
    assert crack(records, plik) == expected

def test_apply_results():
    found = {"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8": "password",
      "8846f7eaee8fb117ad06bdd830b7586c": "password"}
    records = [HashRecord(1, "User", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1),
      HashRecord(2, None, "f10e2821bbbea527ea02200352313bc059445190", Algorithm.SHA1),
      HashRecord(3, None, "8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM)]
    assert apply_results(records, found) == [(True, "password"), (False, None), (True, "password")]