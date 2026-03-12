#!/usr/bin/env python3
"""
engine.py — Password Auditor core analysis engine
"""

import re
import math
import hashlib
import secrets
import string
import json
import time
import urllib.request
import urllib.error
from pathlib import Path
from dataclasses import dataclass

# ── Load wordlist ─────────────────────────────────────────────────────────────
_DATA_FILE = Path(__file__).parent / "data" / "wordlist.json"

def _load_wordlist() -> dict:
    try:
        with open(_DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"Wordlist not found at {_DATA_FILE}\n"
            "Make sure the 'data/wordlist.json' file is in the same folder as engine.py"
        )

_wordlist        = _load_wordlist()
COMMON_PASSWORDS = set(_wordlist["common_passwords"])
KEYBOARD_WALKS   = _wordlist["keyboard_walks"]
_WORDS           = _wordlist["passphrase_words"]

# ── Pre-computed hash tables for fast attack simulation ───────────────────────
# Built once at startup — avoids rehashing thousands of words on every run
_ATTACK_WORDS    = list(COMMON_PASSWORDS) + _WORDS[:2000]
_HYBRID_WORDS    = list(COMMON_PASSWORDS)[:300] + _WORDS[:500]
_DICT_MD5        = {hashlib.md5(w.encode()).hexdigest():  w for w in _ATTACK_WORDS}
_DICT_SHA1       = {hashlib.sha1(w.encode()).hexdigest(): w for w in _ATTACK_WORDS}

_HYBRID_SUFFIXES = [
    "1","12","123","1234","12345","123456",
    "!","!!","@","#","2020","2021","2022","2023","2024","2025","2026",
    "01","99","00","007","69","666","777","888","999",
    "!1","@1","#1","1!","1@","!@#","abc","xyz",
]

# Pre-compute hybrid candidates and their hashes once
_HYBRID_TABLE: dict[str, tuple[str, str]] = {}  # md5 -> (word, suffix)
for _w in _HYBRID_WORDS:
    for _s in _HYBRID_SUFFIXES:
        for _c in [_w + _s, _s + _w, _w.capitalize() + _s, _w.upper() + _s]:
            _HYBRID_TABLE[hashlib.md5(_c.encode()).hexdigest()] = (_w, _s)

# Hashcat-style rule mutations — applied to each word in the rule table
# Mirrors the most common rules in Hashcat's best64.rule
def _apply_rules(word: str):
    """Yield mutated candidates from a single word using common Hashcat rules."""
    w  = word
    wc = word.capitalize()
    wu = word.upper()
    wl = word.lower()
    wr = word[::-1]           # reverse

    leet = str.maketrans("aeiost", "@3!0$+")

    yield w
    yield wc
    yield wu
    yield wr
    yield wc + "!"
    yield wc + "1"
    yield wc + "123"
    yield wu + "!"
    yield w + w                                     # double: passwordpassword
    yield wc[0] + wl[1:] if wl else wc             # first char upper only
    yield wl.translate(leet)                        # leet: p@ssw0rd
    yield wc.translate(leet)                        # leet capitalize
    yield w[1:] if len(w) > 1 else w               # delete first char
    yield w[:-1] if len(w) > 1 else w              # delete last char
    yield w[0] + wu[1:] if wu else w               # toggle first upper
    # Append common special chars
    for suffix in ["!", "@", "#", "1", "123", "2024", "2025"]:
        yield wc + suffix
        yield wu + suffix
        yield wr + suffix

# Pre-build rule mutation table
_RULE_WORDS = list(COMMON_PASSWORDS)[:200] + _WORDS[:300]
_RULE_TABLE: dict[str, str] = {}  # md5 -> original_word
for _w in _RULE_WORDS:
    for _mutant in _apply_rules(_w):
        _h = hashlib.md5(_mutant.encode()).hexdigest()
        if _h not in _RULE_TABLE:
            _RULE_TABLE[_h] = _mutant

# ── Leet speak map ────────────────────────────────────────────────────────────
LEET_MAP = str.maketrans("@43!10$5", "aaeiioss")

# ── Character set size ────────────────────────────────────────────────────────
def charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password): size += 26
    if re.search(r"[A-Z]", password): size += 26
    if re.search(r"[0-9]", password): size += 10
    if re.search(r"[^a-zA-Z0-9]", password): size += 32
    return max(size, 1)

# ── Entropy ───────────────────────────────────────────────────────────────────
def calculate_entropy(password: str) -> float:
    cs = charset_size(password)
    return round(len(password) * math.log2(cs), 2)

# ── Crack time estimation ─────────────────────────────────────────────────────
ATTACK_SPEEDS = {
    "Online (throttled)":   100,
    "Online (unthrottled)": 10_000,
    "Offline MD5 (GPU)":    60_000_000_000,
    "Offline bcrypt":       10_000,
}

def crack_time(password: str) -> dict:
    cs     = charset_size(password)
    combos = cs ** len(password)
    return {attack: _format_time(combos / speed) for attack, speed in ATTACK_SPEEDS.items()}

def _format_time(seconds: float) -> str:
    if seconds < 1:          return "instantly"
    if seconds < 60:         return f"{int(seconds)} seconds"
    if seconds < 3600:       return f"{int(seconds/60)} minutes"
    if seconds < 86400:      return f"{int(seconds/3600)} hours"
    if seconds < 2592000:    return f"{int(seconds/86400)} days"
    if seconds < 31536000:   return f"{int(seconds/2592000)} months"
    if seconds < 3153600000: return f"{int(seconds/31536000)} years"
    return "centuries"

# ── Pattern detection ─────────────────────────────────────────────────────────
@dataclass
class Issue:
    severity: str
    code:     str
    message:  str

def detect_patterns(password: str) -> list:
    issues = []
    lower  = password.lower()
    deleet = lower.translate(LEET_MAP)

    if len(password) < 8:
        issues.append(Issue("critical", "TOO_SHORT",
            f"Password is only {len(password)} characters (minimum 12 recommended)"))
    elif len(password) < 12:
        issues.append(Issue("high", "SHORT",
            f"Password is {len(password)} characters — 12+ is recommended"))
    elif len(password) < 16:
        issues.append(Issue("low", "MODERATE_LENGTH",
            f"Good length ({len(password)} chars) — 16+ is ideal for sensitive accounts"))

    if lower in COMMON_PASSWORDS or deleet in COMMON_PASSWORDS:
        issues.append(Issue("critical", "COMMON",
            "This is one of the most commonly used passwords"))

    for walk in KEYBOARD_WALKS:
        if walk in lower:
            issues.append(Issue("critical", "KEYBOARD_WALK",
                f"Contains keyboard pattern '{walk}'"))
            break

    if re.search(r"(.)\1{2,}", password):
        issues.append(Issue("high", "REPEATED_CHARS",
            "Contains 3+ repeated characters in a row"))

    if re.search(r"(012|123|234|345|456|567|678|789|890|987|876|765|654|543|432|321|210)", password):
        issues.append(Issue("high", "SEQUENTIAL_NUMBERS", "Contains sequential numbers"))

    if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)", lower):
        issues.append(Issue("high", "SEQUENTIAL_LETTERS", "Contains sequential letters"))

    if re.search(r"(19|20)\d{2}", password):
        issues.append(Issue("medium", "YEAR_PATTERN",
            "Contains what looks like a year — attackers try these first"))

    if re.search(r"\b(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b", password):
        issues.append(Issue("medium", "DATE_PATTERN", "Contains a date pattern (MMDD or similar)"))

    if lower != deleet and (deleet in COMMON_PASSWORDS or
            any(walk in deleet for walk in KEYBOARD_WALKS)):
        issues.append(Issue("high", "LEET_SPEAK",
            "Leet speak substitution detected — attackers check these automatically"))

    if not re.search(r"[A-Z]", password):
        issues.append(Issue("medium", "NO_UPPERCASE", "No uppercase letters"))
    if not re.search(r"[a-z]", password):
        issues.append(Issue("medium", "NO_LOWERCASE", "No lowercase letters"))
    if not re.search(r"[0-9]", password):
        issues.append(Issue("medium", "NO_NUMBERS", "No numbers"))
    if not re.search(r"[^a-zA-Z0-9]", password):
        issues.append(Issue("low", "NO_SYMBOLS",
            "No special characters — adding them multiplies crack time significantly"))

    return issues

# ── HaveIBeenPwned breach check ───────────────────────────────────────────────
def check_breach(password: str) -> tuple:
    sha1   = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={"User-Agent": "PasswordAuditor/2.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
        for line in body.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return True, int(count)
        return False, 0
    except urllib.error.URLError:
        return None, 0

# ── Attack Simulation (100% offline) ─────────────────────────────────────────
@dataclass
class AttackResult:
    # Dictionary attack
    dict_cracked:  bool  = False
    dict_time_ms:  float = 0.0
    dict_attempts: int   = 0

    # Hybrid attack (word + suffix)
    hybrid_cracked:  bool  = False
    hybrid_time_ms:  float = 0.0
    hybrid_attempts: int   = 0
    hybrid_word:     str   = ""
    hybrid_suffix:   str   = ""

    # Rule-based attack (Hashcat-style mutations)
    rule_cracked:   bool  = False
    rule_time_ms:   float = 0.0
    rule_attempts:  int   = 0
    rule_mutant:    str   = ""   # the exact mutated form that matched

    # Hashes shown to user (educational)
    hash_md5:    str = ""
    hash_sha1:   str = ""
    hash_sha256: str = ""


def run_attack_simulation(password: str) -> AttackResult:
    result = AttackResult()

    # Hashes for display only — nothing sent anywhere
    result.hash_md5    = hashlib.md5(password.encode()).hexdigest()
    result.hash_sha1   = hashlib.sha1(password.encode()).hexdigest()
    result.hash_sha256 = hashlib.sha256(password.encode()).hexdigest()

    lower_pwd = password.lower()

    # ── Attack 1: Dictionary — O(1) lookup via pre-built hash table ───────────
    start = time.perf_counter()
    matched_word = (
        _DICT_MD5.get(result.hash_md5) or
        _DICT_SHA1.get(result.hash_sha1)
    )
    # Also check plain text (case-insensitive)
    if not matched_word:
        if password in COMMON_PASSWORDS or lower_pwd in COMMON_PASSWORDS:
            matched_word = lower_pwd

    result.dict_time_ms  = (time.perf_counter() - start) * 1000
    result.dict_attempts = len(_ATTACK_WORDS)
    if matched_word:
        result.dict_cracked = True

    # ── Attack 2: Hybrid — O(1) lookup via pre-built hash table ──────────────
    start2 = time.perf_counter()
    hybrid_hit = _HYBRID_TABLE.get(result.hash_md5)
    result.hybrid_time_ms  = (time.perf_counter() - start2) * 1000
    result.hybrid_attempts = len(_HYBRID_TABLE)
    if hybrid_hit:
        result.hybrid_cracked = True
        result.hybrid_word    = hybrid_hit[0]
        result.hybrid_suffix  = hybrid_hit[1]

    # ── Attack 3: Rule-based (Hashcat-style) — O(1) lookup ───────────────────
    # Mirrors common Hashcat rules: capitalize, reverse, leet, append specials
    start3 = time.perf_counter()
    rule_hit = _RULE_TABLE.get(result.hash_md5)
    result.rule_time_ms  = (time.perf_counter() - start3) * 1000
    result.rule_attempts = len(_RULE_TABLE)
    if rule_hit:
        result.rule_cracked = True
        result.rule_mutant  = rule_hit

    return result


# ── Scoring ───────────────────────────────────────────────────────────────────
def score_password(entropy: float, issues: list, breached: bool) -> tuple:
    score = 100

    # Charset issues (NO_UPPERCASE, NO_NUMBERS, NO_SYMBOLS) are irrelevant
    # when entropy is already high — a long passphrase doesn't need symbols
    high_entropy = entropy >= 60
    skip_codes   = {"NO_UPPERCASE", "NO_NUMBERS", "NO_SYMBOLS", "NO_LOWERCASE",
                    "MODERATE_LENGTH"} if high_entropy else set()

    deductions = {"critical": 35, "high": 20, "medium": 10, "low": 5}
    for issue in issues:
        if issue.code in skip_codes:
            continue
        score -= deductions.get(issue.severity, 0)

    if entropy >= 80:   score += 10
    elif entropy >= 60: score += 5
    elif entropy < 28:  score -= 20
    elif entropy < 40:  score -= 10

    if breached:
        score -= 50

    score = max(0, min(100, score))

    if score >= 80:   label = "Strong"
    elif score >= 60: label = "Moderate"
    elif score >= 40: label = "Weak"
    else:             label = "Very Weak"

    return score, label

# ── Password generator ────────────────────────────────────────────────────────
def generate_password(length: int = 18, fixed: str = "") -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]"
    if fixed:
        rand_len = max(4, length - len(fixed))
        while True:
            rand_part = "".join(secrets.choice(alphabet) for _ in range(rand_len))
            if (any(c.islower() for c in rand_part) and
                any(c.isupper() for c in rand_part) and
                any(c.isdigit() for c in rand_part) and
                any(c in "!@#$%^&*()-_=+[]" for c in rand_part)):
                if secrets.randbelow(2) == 0:
                    return fixed + rand_part
                else:
                    return rand_part + fixed
    else:
        while True:
            pwd = "".join(secrets.choice(alphabet) for _ in range(length))
            if (any(c.islower() for c in pwd) and
                any(c.isupper() for c in pwd) and
                any(c.isdigit() for c in pwd) and
                any(c in "!@#$%^&*()-_=+[]" for c in pwd)):
                return pwd

def generate_passphrase(num_words: int = 4, separator: str = "-") -> str:
    words  = [secrets.choice(_WORDS) for _ in range(num_words)]
    number = secrets.randbelow(9000) + 1000
    return f"{separator.join(words)}{separator}{number}"

# ── Audit result ──────────────────────────────────────────────────────────────
@dataclass
class AuditResult:
    password:      str
    entropy:       float
    charset:       int
    score:         int
    label:         str
    issues:        list
    crack_times:   dict
    breached:      bool
    breach_count:  int
    breach_api_ok: bool

def audit(password: str, check_hibp: bool = True) -> AuditResult:
    entropy  = calculate_entropy(password)
    cs       = charset_size(password)
    issues   = detect_patterns(password)
    times    = crack_time(password)
    breached = False
    count    = 0
    api_ok   = True

    if check_hibp:
        res, count = check_breach(password)
        if res is None:
            api_ok = False
        elif res:
            breached = True

    score, label = score_password(entropy, issues, breached)

    return AuditResult(
        password      = password,
        entropy       = entropy,
        charset       = cs,
        score         = score,
        label         = label,
        issues        = issues,
        crack_times   = times,
        breached      = breached,
        breach_count  = count,
        breach_api_ok = api_ok,
    )