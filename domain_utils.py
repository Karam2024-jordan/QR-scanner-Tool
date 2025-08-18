import unicodedata

import idna

from constants.url_analysis_constants import KNOWN_BRAND_KEYWORDS


def decode_punycode(domain: str) -> str | None:
    try:
        return idna.decode(domain)
    except idna.IDNAError:
        return None


def detect_mixed_scripts(domain: str) -> bool:
    scripts = set()
    for char in domain:
        if char.isascii():
            scripts.add("Latin")
        else:
            try:
                name = unicodedata.name(char)
                if "CYRILLIC" in name:
                    scripts.add("Cyrillic")
                elif "ARABIC" in name:
                    scripts.add("Arabic")
                elif "HEBREW" in name:
                    scripts.add("Hebrew")
                elif "CJK" in name or "IDEOGRAPHIC" in name:
                    scripts.add("CJK")
                else:
                    scripts.add("Other")
            except ValueError:
                continue
    return len(scripts) > 1


def check_confusable_keywords(domain: str) -> bool:
    domain_lower = domain.lower()
    for word in KNOWN_BRAND_KEYWORDS:
        if word in domain_lower:
            continue
        if ''.join([c for c in domain_lower if c in word]) == word:
            return True
    return False
