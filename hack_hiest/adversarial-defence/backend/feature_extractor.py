# feature_extractor.py
# This file converts a raw text payload into a list of 8 numbers.
# The ML model cannot read words — it only understands numbers.
# Think of this as taking a fingerprint of each attack.

import re
import math

def extract_features(payload):
    # Make sure we're working with a string, even if something weird comes in
    payload = str(payload)
    
    features = []

    # FEATURE 1: Length of the payload
    # Attacks are often longer than normal requests because they contain
    # extra SQL keywords, tags, or encoded characters
    features.append(len(payload))

    # FEATURE 2: Count of special characters ( ' " ; = < > ( ) { } [ ] / \ )
    # Attacks are full of these — SQL uses quotes and semicolons,
    # XSS uses angle brackets, path traversal uses slashes
    special_chars = re.findall(r'[<>\'";=\(\)\{\}\[\]\/\\]', payload)
    features.append(len(special_chars))

    # FEATURE 3: SQL keyword count
    # Count how many SQL keywords appear in the payload (case-insensitive)
    # A normal search query never contains SELECT, UNION, DROP, etc.
    sql_keywords = [
        'SELECT', 'UNION', 'INSERT', 'DROP', 'DELETE',
        'FROM', 'WHERE', 'UPDATE', 'HAVING', 'SLEEP',
        'WAITFOR', 'LOAD_FILE', 'INFORMATION_SCHEMA'
    ]
    sql_count = sum(payload.upper().count(k) for k in sql_keywords)
    features.append(sql_count)

    # FEATURE 4: XSS keyword count
    # Count HTML/JavaScript attack indicators
    # Normal input never has <script>, onerror, javascript: etc.
    xss_keywords = [
        '<script', 'onerror', 'onload', 'javascript:',
        'alert(', 'document.cookie', '<iframe', '<svg',
        'onfocus', 'onmouseover', '<img'
    ]
    xss_count = sum(payload.lower().count(k) for k in xss_keywords)
    features.append(xss_count)

    # FEATURE 5: Path traversal count
    # Count ../ and ..\ patterns — these are used to escape directories
    # and access system files like /etc/passwd
    path_count = payload.count('../') + payload.count('..\\') + payload.count('..%2F')
    features.append(path_count)

    # FEATURE 6: Shannon entropy
    # Entropy measures randomness/complexity of the string.
    # Encoded attacks (like base64 or URL-encoded payloads) have HIGH entropy
    # because every character is "random-looking"
    # Normal words like "hello world" have LOW entropy
    if len(payload) > 0:
        freq = {}
        for char in payload:
            freq[char] = freq.get(char, 0) + 1
        entropy = -sum(
            (count / len(payload)) * math.log2(count / len(payload))
            for count in freq.values()
        )
    else:
        entropy = 0
    features.append(round(entropy, 4))

    # FEATURE 7: URL encoding count
    # Count % signs — URL encoding like %27 (= ') is used to bypass
    # keyword filters. If a WAF blocks "SELECT", attacker writes "%53ELECT"
    url_encoding_count = payload.count('%')
    features.append(url_encoding_count)

    # FEATURE 8: Digit ratio
    # What fraction of the string is digits?
    # Helps distinguish things like "id=42" (safe) from "1=1" (attack)
    digit_count = sum(1 for c in payload if c.isdigit())
    digit_ratio = round(digit_count / max(len(payload), 1), 4)
    features.append(digit_ratio)

    # Return all 8 numbers as a list
    return features


# These are the names of our 8 features — used for explainability
FEATURE_NAMES = [
    'length',
    'special_chars',
    'sql_keywords',
    'xss_keywords',
    'path_traversal',
    'entropy',
    'url_encoding',
    'digit_ratio'
]