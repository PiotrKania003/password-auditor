import hashlib

from Crypto.Hash import MD4

from pwaudit.loader import Algorithm

def hash_sha1_bytes(password_bytes):
    return hashlib.sha1(password_bytes).hexdigest()

def hash_ntlm_bytes(password_bytes):
    password = password_bytes.decode("utf-8", errors="replace")
    password = password.encode("utf-16-le")
    return MD4.new(password).hexdigest()

def build_targets(records):
    sha1_targets = set()
    ntlm_targets = set()
    for r in records:
        if r.algorithm == Algorithm.SHA1:
            sha1_targets.add(r.hash_value)
        elif r. algorithm == Algorithm.NTLM:
            ntlm_targets.add(r.hash_value)
    return sha1_targets, ntlm_targets

def read_wordlist(path):
    with open(path, "rb") as f:
        for line in f:
            line = line.rstrip(b"\r\n")
            if line == b"":
                continue
            yield line

def crack(records, wordlist_path):
    sha1_targets, ntlm_targets = build_targets(records)
    found = {}
    for target in read_wordlist(wordlist_path):
        password = target.decode("utf-8", errors="replace")
        if sha1_targets:
            sha1_hash = hash_sha1_bytes(target)
            if sha1_hash in sha1_targets:
                found[sha1_hash] = password
        if ntlm_targets:
            ntlm_hash = hash_ntlm_bytes(target)
            if ntlm_hash in ntlm_targets:
                found[ntlm_hash] = password
    return found

def apply_results(records, found):
    targets = list()
    for r in records:
        if r.hash_value in found:
            targets.append((True, found[r.hash_value]))
        else:
            targets.append((False, None))
    return targets