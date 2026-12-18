import pytest

from pwaudit.hibp import split_hash, parse_range_line, find_in_response

@pytest.mark.parametrize("hash_value, expected_prefix, expected_suffix", [
    ("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
     "5baa6".upper(), "1e4c9b93f3f0682250b6cf8331b7ee68fd8".upper()),
    ("8846f7eaee8fb117ad06bdd830b7586c",
     "8846f".upper(),"7eaee8fb117ad06bdd830b7586c".upper())
])
def test_split_hash(hash_value, expected_prefix, expected_suffix):
    assert split_hash(hash_value) == (expected_prefix, expected_suffix)

@pytest.mark.parametrize("line, expected_suffix, expected_count", [
    ("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659354\r\n",
     "1E4C9B93F3F0682250B6CF8331B7EE68FD8", 9659354)
])
def test_parse_range_line(line, expected_suffix, expected_count):
    assert parse_range_line(line) == (expected_suffix, expected_count)

@pytest.mark.parametrize("response_text, suffix, expected_count", [
    ("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659354\r\n",
     "1E4C9B93F3F0682250B6CF8331B7EE68FD8", 9659354),
    ("1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659354\r\n",
     "821bbbea527ea02200352313bc059445190".upper(), 0),
    ("\r\n",
     "1E4C9B93F3F0682250B6CF8331B7EE68FD8", 0),
    ("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n",
     "1E4C9B93F3F0682250B6CF8331B7EE68FD8", 0)
])
def test_find_in_response(response_text, suffix, expected_count):
    assert find_in_response(response_text, suffix) == expected_count