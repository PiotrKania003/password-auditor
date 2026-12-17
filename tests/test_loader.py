import pytest

from pwaudit.loader import HashRecord, Algorithm, hexdigits_checker, detect_algorithm, LoadError, parse_line, load_file


@pytest.mark.parametrize("line_number, username, hash_value, algorithm, expected", [
    (1,
     "GigaKot",
     "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
     Algorithm.SHA1,
     HashRecord(1, "GigaKot", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1))
])
def test_hash_record(line_number, username, hash_value, algorithm, expected):
    assert HashRecord(line_number, username, hash_value, algorithm) == expected

@pytest.mark.parametrize("string_value, expected", [
    ("5baa61", True),
    ("5BAA61", True),
    ("zz", False),
    ("12 34", False),
    ("", False)
])
def test_hexdigits_checker(string_value, expected):
    assert hexdigits_checker(string_value) == expected

@pytest.mark.parametrize("hash_value, expected", [
    ("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1),
    ("8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM),
    ("8846f7eaee8fb117ad06", None)
])
def test_detect_algorithm(hash_value, expected):
    assert detect_algorithm(hash_value) == expected

@pytest.mark.parametrize("line, line_number, expected", [
    ("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", 12,
     HashRecord(12, None, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1)),
    ("8846f7eaee8fb117ad06bdd830b7586c", 3,
     HashRecord(3, None, "8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM)),
    ("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", 3,
     HashRecord(3, None, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1)),
    ("jkowalski:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", 3,
     HashRecord(3, "jkowalski", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1)),
    ("a:b:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", 3,
     HashRecord(3, "a:b", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1)),
    ("5BAA61E4C9B93F3F0682", 3,
     LoadError(3, "5BAA61E4C9B93F3F0682", "Provided hash is not supported")),
    ("8846f7eaee8fb117zz06bdd830b7586c", 3,
     LoadError(3, "8846f7eaee8fb117zz06bdd830b7586c", "Provided string is not a hash")),
    ("", 3,
     None),
    ("   ", 3,
     None)
])
def test_parse_line(line, line_number, expected):
    assert parse_line(line, line_number) == expected

@pytest.mark.parametrize("line, line_number, forced, expected", [
    ("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", 12, Algorithm.SHA1,
     HashRecord(12, None, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", Algorithm.SHA1)),
    ("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", 3, Algorithm.NTLM,
     LoadError(3, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", "Detected algorithm do not match forced one")),
    ("8846f7eaee8fb117ad06bdd830b7586c", 3, Algorithm.NTLM,
     HashRecord(3, None, "8846f7eaee8fb117ad06bdd830b7586c", Algorithm.NTLM)),
    ("8846f7eaee8fb117ad06bdd830b7586c", 3, Algorithm.SHA1,
     LoadError(3, "8846f7eaee8fb117ad06bdd830b7586c", "Detected algorithm do not match forced one"))
])
def test_parse_line_forced(line, line_number, forced, expected):
    assert parse_line(line, line_number, forced) == expected


def test_load_file_one_error(tmp_path):
    plik = tmp_path / "dane.txt"
    plik.write_text("jkowalski:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"
                    "a:b:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"
                    "8846f7eaee8fb117zz06bdd830b7586c", encoding="utf-8")
    records, errors = load_file(plik)
    assert records[0].username == "jkowalski"
    assert records[1].username == "a:b"
    assert errors[0].line_number == 3

def test_load_file_empty_line(tmp_path):
    plik = tmp_path / "dane.txt"
    plik.write_text("jkowalski:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"
                    "\n"
                    "8846f7eaee8fb117zz06bdd830b7586c", encoding="utf-8")
    records, errors = load_file(plik)
    assert records[0].username == "jkowalski"
    assert errors[0].line_number == 3

def test_load_file_BOM_at_beggining(tmp_path):
    plik = tmp_path / "dane.txt"
    plik.write_bytes(b"\xef\xbb\xbf" + "jkowalski:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"
                    "\n"
                    "8846f7eaee8fb117zz06bdd830b7586c".encode("utf-8"))
    records, errors = load_file(plik)
    assert records[0].username == "jkowalski"
    assert errors[0].line_number == 3

def test_load_file_bad_byte(tmp_path):
    plik = tmp_path / "dane.txt"
    plik.write_bytes(b"5BAA61E4C9B93F3F0682250B6CF8331B7EE6\xff\n"+
                    "a:b:5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8\n"
                    "8846f7eaee8fb117zz06bdd830b7586c".encode("utf-8"))
    records, errors = load_file(plik)
    assert records[0].username == "a:b"
    assert errors[1].line_number == 3

def test_load_file_file_not_found(tmp_path):
    pytest.raises(FileNotFoundError, load_file, tmp_path / "dane.txt")