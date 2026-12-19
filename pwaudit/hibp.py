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
    if len(line_split) != 2:
        return None
    try:
        return line_split[0], int(line_split[1])
    except ValueError:
        return None

def find_in_response(response_text, suffix):
    for response in response_text.splitlines():
        if response is None or response == "":
            continue
        else:
            value = parse_range_line(response)
            if value is not None:
                response_suffix, hibp_count = value
                if response_suffix == suffix:
                    return hibp_count
    return 0

def fetch_range(prefix, algorithm, http_get=requests.get):
    address = BASE_URL + prefix
    params = ""
    headers = {"User-Agent": USER_AGENT, "Add-Padding": "true"}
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
    keys = set()
    for r in records:
        prefix, _ = split_hash(r.hash_value)
        keys.add((r.algorithm, prefix))
    return keys

def check_records(records, http_get=requests.get, sleep=time.sleep):
    keys = collect_keys(records)
    cache = {}
    results = list()
    for algorithm, prefix in keys:
        response = fetch_with_retry(prefix, algorithm, attempts = 3, http_get=http_get, sleep=sleep)
        cache[algorithm, prefix] = response
    for r in records:
        prefix, suffix = split_hash(r.hash_value)
        if cache.get((r.algorithm, prefix)) is None:
            results.append(None)
        else:
            results.append(find_in_response(cache[r.algorithm, prefix], suffix))
    return results