import time
import requests

from pwaudit.loader import Algorithm

BASE_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "pwaudit-password-auditor"

def split_hash(hash_value):
    return hash_value[:5].upper(), hash_value[5:].upper()

def parse_range_line(line):
    line = line.strip()
    line_split = line.split(":", 1)
    return line_split[0], int(line_split[1])

def find_in_response(response_text, suffix):
    for response in response_text.splitlines():
        if response is None or response == "":
            continue
        else:
            response = response.strip().split(":", 1)
            if response[0] == suffix:
                return int(response[1])
    return 0

def fetch_range(prefix, algorithm, http_get=requests.get):
    address = BASE_URL + prefix
    params = ""
    headers = {"User-Agent": USER_AGENT, "Add_Padding": "True"}
    if algorithm == Algorithm.NTLM:
        params = {"mode": "ntlm"}
    else:
        params = {"mode": None}
    response = http_get(address, headers= headers, params=params, timeout=10)
    response.raise_for_status()
    return response.text

def fetch_with_retry(prefix, algorithm, attempts=3, http_get=requests.get, sleep=time.sleep):
    for attempt in range(attempts):
        try:
            return fetch_range(prefix, algorithm, http_get)
        except requests.RequestException:
            if attempt < attempts - 1:
                sleep(attempt+1)
    return None

def check_hash(hash_value, algorithm, attempts=3, http_get=requests.get, sleep=time.sleep):
    prefix, suffix = split_hash(hash_value)
    response = fetch_with_retry(prefix, algorithm, attempts, http_get, sleep)
    if response is None:
        return None
    else:
        return find_in_response(response, suffix)

def collect_keys(records):
    pairs = set()
    for r in records:
        pairs.add(( r.algorithm, r.hash_value))
    return pairs

def check_records(records, http_get=requests.get):
    collector = collect_keys(records)
    cache = {}
    count = set()
    for algorithm, hash_value in collector:
        prefix, suffix = split_hash(hash_value)
        response = fetch_with_retry(prefix, algorithm, http_get)
        cache[prefix] = response
    for r in records:
        prefix, suffix = split_hash(r.hash_value)
        if cache.get(prefix) is None:
            count.add((prefix, None))
        else:
            count.add(find_in_response(cache[prefix], suffix))
    return count