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