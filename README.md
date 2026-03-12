# Password Auditor

A professional command-line password audit tool written in Python. Analyzes your password the way an attacker would — detects patterns, estimates crack times based on real GPU benchmarks, checks if it appeared in a real data breach, and simulates dictionary, hybrid, and rule-based attacks locally.

Zero external dependencies. Your password never leaves your machine in readable form.

![Password Auditor Screenshot](Password_Audit.png)

---

## Project Structure

```
password-auditor/
    password_auditor.py     CLI interface
    engine.py               Core analysis engine
    data/
        wordlist.json       EFF 2016 base + 253 modern words (2026 edition)
    README.md
```

---

## Features

### Audit
- Calculates entropy in bits — the cryptographic measure of true randomness
- Detects keyboard walks (`qwerty`, `asdfgh`, `1q2w3e`), sequential characters, repeated chars, date/year patterns, leet speak substitutions
- Checks against 150+ most common passwords
- Assigns severity levels: `critical` / `high` / `medium` / `low`
- Final score 0–100 with label: Very Weak / Weak / Moderate / Strong

### Breach Check (HaveIBeenPwned)
- Checks against billions of leaked passwords
- Uses **k-anonymity** — only 5 characters of the SHA1 hash are sent, your full password is never transmitted
- Shows how many times the password appeared in known breaches

### Crack Time Estimation
Based on real RTX 4090 GPU benchmarks:
- Online throttled (100 guesses/sec)
- Online unthrottled (10,000 guesses/sec)
- Offline MD5 cracking (60 billion hashes/sec)
- Offline bcrypt cracking (10,000 hashes/sec)

### Attack Simulation (`--attack`)
100% offline — nothing is sent anywhere. Simulates three real-world attack techniques:

**Attack 1 — Dictionary attack**
Tries every word in our 5,886-word list + 150 common passwords directly against your hash. A weak password like `password` or `hello` gets cracked in under 1ms.

**Attack 2 — Hybrid attack**
Takes each word and appends common suffixes: `summer` + `2024`, `password` + `123!`, `admin` + `!!`. This is the #1 technique real attackers use and catches passwords people think are clever.

**Attack 3 — Rule-based attack (Hashcat-style)**
Applies mutation rules to each word — the same rules used by Hashcat's `best64.rule` file:
- Capitalize: `password` → `Password`
- Reverse: `password` → `drowssap`
- Leet speak: `password` → `p@ssw0rd`
- Append specials: `password` → `Password!`, `Password123`, `Password2024`
- Uppercase: `password` → `PASSWORD`
- Toggle first char: `password` → `Password`

All three attack tables are pre-computed at startup so every lookup is O(1) — the entire simulation runs in under 1ms.

Also shows your password hashes (MD5, SHA1, SHA256) as an educational demonstration of what gets stolen from databases and reversed.

### Password Generator (`--suggest`, `--generate`)
- Cryptographically secure random passwords via Python's `secrets` module
- Passphrases from the **2026 EFF wordlist** — 5,886 words
- User controls length (`-l`) and word count (`-w`)
- Fix a personal word inside the generated password with `-f` — the random part fills the remaining length and the fixed word is placed randomly at the start or end (`Door4s8d@/` or `4s8d@/Door`)

---

## Requirements

Python 3.10 or higher. No third-party packages.

---

## Getting Started

```bash
git clone https://github.com/AnassElhamri/password-auditor.git
cd password-auditor
python password_auditor.py
```

---

## Usage

```bash
# Standard audit (score + breach check + issues)
python password_auditor.py

# Add offline attack simulation
python password_auditor.py --attack

# Add strong password suggestions
python password_auditor.py --suggest

# Full audit — everything
python password_auditor.py --attack --suggest

# Offline mode — no internet at all
python password_auditor.py --no-breach --attack --suggest

# Show password as you type instead of hidden input
python password_auditor.py --show

# Generate strong passwords without auditing
python password_auditor.py --generate

# Custom length and word count
python password_auditor.py --generate -l 24 -w 5

# Fix a word inside the generated password
python password_auditor.py --generate -f Door -l 10

# Fixed word works with --suggest too
python password_auditor.py --suggest -f Door -l 14

# Save full report to JSON
python password_auditor.py --attack -o report.json
```

---

## How the Breach Check Works

1. Your machine computes the SHA1 hash of your password
2. Only the **first 5 characters** of that hash are sent to the HaveIBeenPwned API
3. The API returns hundreds of hashes that start with those 5 characters
4. Your machine checks locally if your full hash is in the list

The server never sees your password or full hash. This technique is called **k-anonymity**, designed by Troy Hunt (creator of HaveIBeenPwned).

---

## The 2026 Wordlist

The passphrase generator uses an updated version of the EFF Large Wordlist (originally published 2016).

We kept the best 5,633 words from the original and added **253 modern words** people actually think in today:

- **Social media:** tiktok, discord, spotify, reddit, twitch, streamer, hashtag, viral
- **AI & tech:** chatbot, deepfake, blockchain, crypto, docker, deploy, pipeline, token
- **Gaming:** esports, loadout, respawn, dungeon, speedrun, tournament, ranked
- **Culture:** selfie, burnout, quarantine, vibe, hustle, aesthetic, collab
- **Food:** avocado, matcha, sourdough, oatmilk, kombucha, espresso

**Why this matters:** passphrases work because the words are random AND memorable. A word you use daily is easier to remember than an obscure 2016 dictionary word.

| Wordlist | Words | 4-word combinations | Entropy |
|----------|-------|---------------------|---------|
| EFF 2016 | 7,776 | 3.6 trillion | 51.7 bits |
| Ours 2026 | 5,886 | 1.2 trillion | 50.1 bits |
| Ours 2026 + number | 5,886 | 12+ trillion | ~53 bits |

---

## Severity Levels

| Level    | Meaning                                      |
|----------|----------------------------------------------|
| Critical | Must fix immediately                         |
| High     | Serious weakness attackers exploit first     |
| Medium   | Reduces security significantly               |
| Low      | Minor improvement recommended                |

---

## License

MIT