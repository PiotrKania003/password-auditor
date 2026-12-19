import pytest
from requests import HTTPError

from pwaudit.hibp import split_hash, parse_range_line, find_in_response, fetch_range, BASE_URL, USER_AGENT
from pwaudit.loader import Algorithm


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

class FalseResponse:
    def __init__(self, text, error=None):
        self.text = text
        self.error = error

    def raise_for_status(self):
        if self.error:
            raise self.error
        pass

requests = []

def false_get(url, **kwargs):
    requests.append((url, kwargs))
    if kwargs.get("params", {}).get("mode") == "ntlm":
        return FalseResponse("7eaee8fb117ad06bdd830b7586c:5")
    return FalseResponse("1e4c9b93f3f0682250b6cf8331b7ee68fd8:5")

def false_get_error(url, **kwargs):
    requests.append((url, kwargs))
    return FalseResponse("", error=HTTPError())

@pytest.mark.parametrize("prefix, algorithm, http_get, expected", [
    ("5BAA6", Algorithm.SHA1,
     false_get,
     "1e4c9b93f3f0682250b6cf8331b7ee68fd8:5"),
    ("8846f".upper(), Algorithm.NTLM,
     false_get,
     "7eaee8fb117ad06bdd830b7586c:5")
])
def test_fetch_range(prefix, algorithm, http_get, expected):
    assert fetch_range(prefix, algorithm, http_get) == expected

def test_fetch_range_raises_http_error():
    with pytest.raises(HTTPError):
        fetch_range("5BAA6", Algorithm.SHA1, false_get_error)