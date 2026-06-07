"""
Utility password: strength meter + auto suggestion.
Tanpa library eksternal.
"""

import secrets
import string


def password_strength(password: str) -> dict:
    """
    Hitung kekuatan password.
    Return dict: {score (0-100), level: 'lemah'|'sedang'|'kuat', reasons: [...]}
    """
    score = 0
    reasons = []

    length = len(password)
    if length >= 8:
        score += 20
    else:
        reasons.append(f"Panjang minimal 8 karakter (sekarang {length}).")
    if length >= 12:
        score += 15
    if length >= 16:
        score += 10

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    if has_lower:
        score += 10
    else:
        reasons.append("Tambahkan huruf kecil.")
    if has_upper:
        score += 10
    else:
        reasons.append("Tambahkan huruf besar.")
    if has_digit:
        score += 10
    else:
        reasons.append("Tambahkan angka.")
    if has_symbol:
        score += 15
    else:
        reasons.append("Tambahkan simbol (!@#$ dll).")

    # variasi karakter unik
    unique_ratio = len(set(password)) / max(length, 1)
    if unique_ratio > 0.7:
        score += 10

    # penalti pola umum
    common = ["123", "abc", "qwerty", "password", "admin", "111", "000"]
    lower = password.lower()
    for c in common:
        if c in lower:
            score -= 20
            reasons.append(f"Hindari pola umum '{c}'.")
            break

    score = max(0, min(100, score))

    if score < 50:
        level = "lemah"
    elif score < 75:
        level = "sedang"
    else:
        level = "kuat"

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "allowed": level in ("sedang", "kuat"),
    }


def suggest_password(length: int = 16) -> str:
    """
    Buat password acak yang kuat: campuran huruf besar/kecil, angka, simbol.
    Pakai secrets (stdlib) supaya aman secara kriptografis.
    """
    if length < 12:
        length = 12
    alphabet_sets = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*()-_=+[]{}",
    ]
    # pastikan minimal 1 karakter dari tiap set
    pwd = [secrets.choice(s) for s in alphabet_sets]
    all_chars = "".join(alphabet_sets)
    pwd += [secrets.choice(all_chars) for _ in range(length - len(pwd))]
    # acak urutannya
    for i in range(len(pwd) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pwd[i], pwd[j] = pwd[j], pwd[i]
    return "".join(pwd)
