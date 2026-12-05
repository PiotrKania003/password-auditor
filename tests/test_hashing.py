from Crypto.Hash import MD4
import hashlib

def test_MD4hashing():
    pwd = "password".encode("utf-16-le")
    md4 = MD4.new(pwd).hexdigest()
    assert md4 == "8846f7eaee8fb117ad06bdd830b7586c"

def test_SHA1hashing():
    pwd = "password".encode("utf-8")
    sha1 = hashlib.new("sha1", pwd).hexdigest()
    assert sha1 == "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"