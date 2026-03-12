#!/usr/bin/env python3
"""
password_auditor.py — Professional password audit tool.

Usage:
    python password_auditor.py
    python password_auditor.py --no-breach
    python password_auditor.py --show
    python password_auditor.py --generate
    python password_auditor.py -o report.json
    python password_auditor.py -l 24 -w 5
"""

import sys
import json
import argparse
import getpass
import os

# Enable ANSI colors on Windows
if sys.platform == "win32":
    os.system("")
from engine import (audit, AuditResult, Issue,
                    generate_password, generate_passphrase,
                    run_attack_simulation, AttackResult)

# ── Colors ────────────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    GRAY   = "\033[90m"
    BG_RED = "\033[41m"
    BG_GRN = "\033[42m"
    BG_YEL = "\033[43m"

SEVERITY_COLOR = {
    "critical": f"{C.BOLD}{C.RED}",
    "high":     f"{C.RED}",
    "medium":   f"{C.YELLOW}",
    "low":      f"{C.CYAN}",
}
SEVERITY_ICON = {
    "critical": "CRITICAL",
    "high":     "HIGH    ",
    "medium":   "MEDIUM  ",
    "low":      "LOW     ",
}

# ── Banner ────────────────────────────────────────────────────────────────────
def print_banner():
    print(f"""\
{C.CYAN}{C.BOLD}
  ██████╗  █████╗ ███████╗███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗
  ██╔══██╗██╔══██╗██╔════╝██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗
  ██████╔╝███████║███████╗███████╗██║ █╗ ██║██║   ██║██████╔╝██║  ██║
  ██╔═══╝ ██╔══██║╚════██║╚════██║██║███╗██║██║   ██║██╔══██╗██║  ██║
  ██║     ██║  ██║███████║███████║╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝
  ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝
{C.RESET}{C.GRAY}  Password Audit  |  Breach Check  |  Entropy  |  Attack Simulation{C.RESET}
""")

# ── Score bar ─────────────────────────────────────────────────────────────────
def score_bar(score: int) -> str:
    width  = 40
    filled = int(width * score / 100)
    color  = C.GREEN if score >= 80 else C.YELLOW if score >= 40 else C.RED
    return f"{color}{'█' * filled}{C.GRAY}{'░' * (width - filled)}{C.RESET}"

# ── Attack simulation display ─────────────────────────────────────────────────
def print_attack_report(atk: AttackResult):
    print(f"\n  {C.BOLD}{C.RED}{'─'*68}{C.RESET}")
    print(f"  {C.BOLD}{C.RED}⚔  ATTACK SIMULATION{C.RESET}  {C.GRAY}(100% offline — nothing sent anywhere){C.RESET}")
    print(f"  {C.BOLD}{C.RED}{'─'*68}{C.RESET}")

    # Hashes
    print(f"\n  {C.BOLD}YOUR PASSWORD HASHES{C.RESET}  {C.GRAY}(what gets stolen from databases){C.RESET}")
    print(f"  {C.GRAY}MD5    {C.RESET}{C.YELLOW}{atk.hash_md5}{C.RESET}")
    print(f"  {C.GRAY}SHA1   {C.RESET}{C.YELLOW}{atk.hash_sha1}{C.RESET}")
    print(f"  {C.GRAY}SHA256 {C.RESET}{C.CYAN}{atk.hash_sha256}{C.RESET}")
    print(f"  {C.GRAY}  Attackers steal these from databases and try to reverse them.{C.RESET}\n")

    # Dictionary attack
    print(f"  {C.BOLD}ATTACK 1 — Dictionary{C.RESET}  {C.GRAY}(tries common passwords & wordlist directly){C.RESET}")
    if atk.dict_cracked:
        print(f"  {C.BG_RED}{C.BOLD} CRACKED {C.RESET} {C.RED}Found after {atk.dict_attempts:,} attempts in {atk.dict_time_ms:.1f}ms{C.RESET}")
        print(f"  {C.RED}  Any attacker would crack this in under a second.{C.RESET}")
    else:
        print(f"  {C.GREEN}  → Survived {atk.dict_attempts:,} dictionary attempts ({atk.dict_time_ms:.1f}ms){C.RESET}")

    # Hybrid attack
    print(f"\n  {C.BOLD}ATTACK 2 — Hybrid{C.RESET}  {C.GRAY}(word + numbers/symbols: 'password123', 'summer2024!'){C.RESET}")
    if atk.hybrid_cracked:
        print(f"  {C.BG_RED}{C.BOLD} CRACKED {C.RESET} {C.RED}Found after {atk.hybrid_attempts:,} attempts in {atk.hybrid_time_ms:.1f}ms{C.RESET}")
        print(f"  {C.RED}  Pattern: '{atk.hybrid_word}' + '{atk.hybrid_suffix}'{C.RESET}")
        print(f"  {C.RED}  Hybrid attacks crack 80% of passwords people think are clever.{C.RESET}")
    else:
        print(f"  {C.GREEN}  → Survived {atk.hybrid_attempts:,} hybrid attempts ({atk.hybrid_time_ms:.1f}ms){C.RESET}")

    # Rule-based attack
    print(f"\n  {C.BOLD}ATTACK 3 — Rule-based{C.RESET}  {C.GRAY}(Hashcat-style: leet, reverse, capitalize, append specials){C.RESET}")
    if atk.rule_cracked:
        print(f"  {C.BG_RED}{C.BOLD} CRACKED {C.RESET} {C.RED}Found after {atk.rule_attempts:,} mutations in {atk.rule_time_ms:.1f}ms{C.RESET}")
        print(f"  {C.RED}  Matched mutation: '{atk.rule_mutant}'{C.RESET}")
        print(f"  {C.RED}  Real attackers apply thousands of rules like this automatically.{C.RESET}")
    else:
        print(f"  {C.GREEN}  → Survived {atk.rule_attempts:,} rule mutations ({atk.rule_time_ms:.1f}ms){C.RESET}")

    # Verdict
    cracked_any = atk.dict_cracked or atk.hybrid_cracked or atk.rule_cracked
    print(f"\n  {C.BOLD}VERDICT{C.RESET}")
    if cracked_any:
        print(f"  {C.BG_RED}{C.BOLD} VULNERABLE {C.RESET} {C.RED}This password would be cracked in a real attack.{C.RESET}")
        print(f"  {C.RED}  Change it immediately. Use the suggestions below.{C.RESET}")
    else:
        print(f"  {C.BG_GRN}{C.BOLD} SURVIVED {C.RESET} {C.GREEN}Password survived all offline attack simulations.{C.RESET}")
        print(f"  {C.GRAY}  A determined attacker with more resources may still crack it.{C.RESET}")

    print(f"\n  {C.BOLD}{C.RED}{'─'*68}{C.RESET}\n")

# ── Main report ───────────────────────────────────────────────────────────────
def print_report(result: AuditResult, args=None):
    length = getattr(args, "length", 18)
    words  = getattr(args, "words", 4)

    print(f"\n  {C.BOLD}{'─'*68}{C.RESET}")

    label_color = C.GREEN if result.score >= 80 else C.YELLOW if result.score >= 50 else C.RED
    print(f"  {C.BOLD}SCORE      {C.RESET}{score_bar(result.score)}  {label_color}{C.BOLD}{result.score}/100  {result.label}{C.RESET}")

    entropy_note = "excellent" if result.entropy >= 80 else "good" if result.entropy >= 60 else "moderate" if result.entropy >= 40 else "weak"
    print(f"  {C.BOLD}ENTROPY    {C.RESET}{C.CYAN}{result.entropy} bits{C.RESET}  {C.GRAY}({entropy_note}){C.RESET}")
    print(f"  {C.BOLD}CHARSET    {C.RESET}{result.charset} possible characters per position")
    print(f"  {C.BOLD}LENGTH     {C.RESET}{len(result.password)} characters")

    print(f"  {C.BOLD}{'─'*68}{C.RESET}")
    if not result.breach_api_ok:
        print(f"  {C.BOLD}BREACH     {C.RESET}{C.GRAY}API unreachable — no internet or service down{C.RESET}")
    elif result.breached:
        print(f"  {C.BOLD}BREACH     {C.RESET}{C.BOLD}{C.BG_RED} FOUND {C.RESET} {C.RED}Seen {result.breach_count:,} times in real data breaches{C.RESET}")
    else:
        print(f"  {C.BOLD}BREACH     {C.RESET}{C.GREEN}Not found in any known data breach{C.RESET}")

    print(f"  {C.BOLD}{'─'*68}{C.RESET}")
    print(f"  {C.BOLD}CRACK TIME ESTIMATES{C.RESET}")
    for attack, t in result.crack_times.items():
        danger  = "instantly" in t or "seconds" in t or "minutes" in t
        t_color = C.RED if danger else C.GREEN if ("centur" in t or "years" in t) else C.YELLOW
        print(f"  {C.GRAY}{attack:<30}{C.RESET} {t_color}{t}{C.RESET}")

    print(f"  {C.BOLD}{'─'*68}{C.RESET}")
    if not result.issues:
        print(f"  {C.GREEN}No issues detected — excellent password.{C.RESET}")
    else:
        print(f"  {C.BOLD}ISSUES FOUND ({len(result.issues)}){C.RESET}")
        for issue in result.issues:
            sc = SEVERITY_COLOR[issue.severity]
            si = SEVERITY_ICON[issue.severity]
            print(f"  {sc}[{si}]{C.RESET}  {issue.message}")

    print(f"  {C.BOLD}{'─'*68}{C.RESET}\n")

    has_critical = any(i.severity == "critical" for i in result.issues)
    has_high     = any(i.severity == "high"     for i in result.issues)
    if has_critical or has_high or result.breached:
        print(f"  {C.BOLD}{C.YELLOW}Recommendations:{C.RESET}")
        if result.breached:
            print(f"  {C.RED}→ This password was leaked. Change it immediately.{C.RESET}")
        if has_critical or has_high:
            print(f"  {C.CYAN}→ Use a passphrase: 4 random words are stronger than complex short passwords.{C.RESET}")
            print(f"  {C.CYAN}→ Use a password manager to generate and store truly random passwords.{C.RESET}")
        print()

    if result.score < 80 and getattr(args, "suggest", False):
        fixed  = getattr(args, "fixed", "")
        print(f"  {C.BOLD}{'─'*68}{C.RESET}")
        print(f"  {C.BOLD}SUGGESTED STRONG PASSWORDS{C.RESET}  {C.GRAY}(cryptographic randomness){C.RESET}\n")
        if fixed:
            print(f"  {C.BOLD}Random passwords with '{C.YELLOW}{fixed}{C.RESET}{C.BOLD}' ({length} total chars):{C.RESET}")
            for _ in range(3):
                pwd = generate_password(length, fixed=fixed)
                highlighted = pwd.replace(fixed, f"{C.YELLOW}{fixed}{C.RESET}{C.GREEN}")
                print(f"  {C.GREEN}  {highlighted}{C.RESET}")
        else:
            print(f"  {C.BOLD}Random passwords ({length} chars):{C.RESET}")
            for _ in range(3):
                print(f"  {C.GREEN}  {generate_password(length)}{C.RESET}")
        print(f"\n  {C.BOLD}Passphrases ({words} words):{C.RESET}  {C.GRAY}(memorable + strong){C.RESET}")
        for _ in range(3):
            print(f"  {C.CYAN}  {generate_passphrase(words)}{C.RESET}")
        print(f"\n  {C.GRAY}  Generated locally. Store in a password manager.{C.RESET}")
        print(f"  {C.BOLD}{'─'*68}{C.RESET}\n")


def save_json(result: AuditResult, atk: AttackResult | None, path: str):
    output = {
        "score":        result.score,
        "label":        result.label,
        "entropy_bits": result.entropy,
        "charset_size": result.charset,
        "length":       len(result.password),
        "breached":     result.breached,
        "breach_count": result.breach_count,
        "crack_times":  result.crack_times,
        "issues": [
            {"severity": i.severity, "code": i.code, "message": i.message}
            for i in result.issues
        ],
    }
    if atk:
        output["attack_simulation"] = {
            "dictionary_cracked":  atk.dict_cracked,
            "dictionary_attempts": atk.dict_attempts,
            "hybrid_cracked":      atk.hybrid_cracked,
            "hybrid_attempts":     atk.hybrid_attempts,
            "hybrid_pattern":      f"{atk.hybrid_word}+{atk.hybrid_suffix}" if atk.hybrid_cracked else "",
            "rule_cracked":        atk.rule_cracked,
            "rule_attempts":       atk.rule_attempts,
            "rule_mutant":         atk.rule_mutant if atk.rule_cracked else "",
            "hashes": {
                "md5":    atk.hash_md5,
                "sha1":   atk.hash_sha1,
                "sha256": atk.hash_sha256,
            }
        }
    with open(path, "w") as f:
        json.dump(output, f, indent=2)
    print(f"  {C.GREEN}Report saved to:{C.RESET} {path}\n")


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="password_auditor",
        description="Professional password audit tool — breach check, entropy, attack simulation.",
    )
    parser.add_argument("--no-breach", action="store_true", help="Skip HaveIBeenPwned breach check")
    parser.add_argument("--attack",    action="store_true", help="Run offline attack simulation")
    parser.add_argument("--suggest",   action="store_true", help="Show suggested strong passwords")
    parser.add_argument("--show",      action="store_true", help="Show password as you type")
    parser.add_argument("--generate",  action="store_true", help="Generate strong passwords only")
    parser.add_argument("-o", "--output", help="Save report to JSON file")
    parser.add_argument("-l", "--length", type=int, default=18, help="Generated password length (default: 18)")
    parser.add_argument("-w", "--words",  type=int, default=4,  help="Passphrase word count (default: 4)")
    parser.add_argument("-f", "--fixed",  default="",           help="Fix a word inside the generated password (e.g. -f Door)")
    args = parser.parse_args()

    print_banner()

    if args.generate:
        fixed = args.fixed
        if fixed and len(fixed) >= args.length:
            print(f"  {C.YELLOW}Warning: fixed word '{fixed}' is {len(fixed)} chars — longer than -{args.length}. Random part will be 4 chars minimum.{C.RESET}\n")
        if fixed:
            print(f"  {C.BOLD}Random passwords with fixed word '{C.YELLOW}{fixed}{C.RESET}{C.BOLD}' ({args.length} total chars):{C.RESET}")
            for _ in range(5):
                pwd = generate_password(args.length, fixed=fixed)
                # Highlight the fixed word inside the output
                highlighted = pwd.replace(fixed, f"{C.YELLOW}{fixed}{C.RESET}{C.GREEN}")
                print(f"  {C.GREEN}  {highlighted}{C.RESET}")
        else:
            print(f"  {C.BOLD}Random passwords ({args.length} chars):{C.RESET}")
            for _ in range(5):
                print(f"  {C.GREEN}  {generate_password(args.length)}{C.RESET}")
        print(f"\n  {C.BOLD}Passphrases ({args.words} words):{C.RESET}")
        for _ in range(5):
            print(f"  {C.CYAN}  {generate_passphrase(args.words)}{C.RESET}")
        print(f"\n  {C.GRAY}  Generated locally with cryptographic randomness.{C.RESET}\n")
        return

    print(f"  {C.GRAY}Your password is never stored or transmitted in plain text.{C.RESET}")
    print(f"  {C.GRAY}Breach check uses k-anonymity — only 5 chars of hash sent.{C.RESET}")
    if args.attack:
        print(f"  {C.GRAY}Attack simulation is 100% offline.{C.RESET}")
    print()

    try:
        if args.show:
            password = input(f"  {C.BOLD}Enter password to audit:{C.RESET} ")
        else:
            password = getpass.getpass(f"  {C.BOLD}Enter password to audit (hidden):{C.RESET} ")
    except KeyboardInterrupt:
        print(f"\n\n  {C.YELLOW}Cancelled.{C.RESET}\n")
        sys.exit(0)

    if not password.strip():
        print(f"\n  {C.RED}No password entered.{C.RESET}\n")
        sys.exit(1)

    print(f"\n  {C.GRAY}Analyzing", end="", flush=True)
    if not args.no_breach:
        print(f" · breach check", end="", flush=True)
    if args.attack:
        print(f" · attack simulation", end="", flush=True)
    print(f"...{C.RESET}", end="", flush=True)

    result = audit(password, check_hibp=not args.no_breach)
    atk    = run_attack_simulation(password) if args.attack else None

    print(f" {C.GREEN}done{C.RESET}")

    if args.attack and atk:
        print_attack_report(atk)
    else:
        print_report(result, args)

    if args.output:
        save_json(result, atk, args.output)


if __name__ == "__main__":
    main()