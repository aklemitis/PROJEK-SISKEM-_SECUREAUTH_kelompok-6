from flask import Blueprint, request, jsonify
import json
import os

# Implementasi Argon2id mandiri (pure Python, tanpa library eksternal)
from api.argon2id_pure import argon2id_hash_encode, argon2id_verify

# Utility password: suggest & strength meter
from api.password_utils import suggest_password, password_strength

api_bp = Blueprint('api', __name__, url_prefix='/api')

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
USER_DB  = os.path.join(BASE_DIR, 'users.json')

# Parameter Argon2id sesuai proposal
ARGON2_PARAMS = dict(m_cost=65536, t_cost=3, parallelism=2, hash_len=32)


# ── Helper ────────────────────────────────────────────────────────────────────

def load_users():
    if not os.path.exists(USER_DB):
        return {}
    try:
        if os.path.getsize(USER_DB) > 0:
            with open(USER_DB, 'r', encoding='utf-8') as f:
                return json.load(f)
    except (json.JSONDecodeError, PermissionError):
        pass
    return {}

def save_users(users):
    with open(USER_DB, 'w', encoding='utf-8') as f:
        json.dump(users, f, indent=4, ensure_ascii=False)


# ── Endpoint: Suggest Password ────────────────────────────────────────────────

@api_bp.route('/suggest', methods=['GET'])
def suggest():
    """
    Generate password acak yang kuat menggunakan password_utils.
    Dijamin minimal 1 karakter dari setiap kategori (besar, kecil, angka, simbol).
    """
    try:
        length = int(request.args.get('length', 16))
    except ValueError:
        length = 16

    password = suggest_password(length)
    return jsonify({"password": password})


# ── Endpoint: Strength Check ──────────────────────────────────────────────────

@api_bp.route('/strength', methods=['POST'])
def strength():
    """
    Cek kekuatan password secara backend menggunakan password_utils.
    Mengembalikan score, level, dan alasan.
    """
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({"ok": False, "message": "Password tidak ditemukan."}), 400

    result = password_strength(data['password'])
    return jsonify({"ok": True, **result})


# ── Endpoint: Register ────────────────────────────────────────────────────────

@api_bp.route('/register', methods=['POST'])
def register():
    """
    Registrasi user baru.
    - Validasi kekuatan password via password_utils
    - Hash password via Argon2id pure Python
    - Simpan hash (bukan plaintext) ke users.json
    """
    data = request.get_json()
    if not data:
        return jsonify({"ok": False, "message": "Format data tidak valid."}), 400

    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({"ok": False, "message": "Username dan password wajib diisi."}), 400

    # Validasi kekuatan password di backend
    strength_result = password_strength(password)
    if not strength_result['allowed']:
        return jsonify({
            "ok": False,
            "message": "Password terlalu lemah. " + " ".join(strength_result['reasons'])
        }), 400

    users = load_users()

    if username in users:
        return jsonify({"ok": False, "message": "Username sudah digunakan!"}), 400

    # Hash password dengan Argon2id — salt di-generate otomatis (16 bytes acak)
    try:
        hashed = argon2id_hash_encode(password.encode('utf-8'), **ARGON2_PARAMS)
    except Exception as e:
        return jsonify({"ok": False, "message": f"Gagal melakukan hashing: {str(e)}"}), 500

    users[username] = hashed  # simpan hash, bukan plaintext

    try:
        save_users(users)
    except PermissionError:
        return jsonify({"ok": False, "message": "Gagal menulis ke database."}), 500

    return jsonify({
        "ok": True,
        "message": "Pendaftaran berhasil! Password tersimpan sebagai hash Argon2id."
    })


# ── Endpoint: Login ───────────────────────────────────────────────────────────

@api_bp.route('/login', methods=['POST'])
def login():
    """
    Verifikasi login.
    - Re-hash password input dengan salt tersimpan via Argon2id
    - Bandingkan menggunakan hmac.compare_digest (constant-time, anti timing attack)
    """
    data = request.get_json()
    if not data:
        return jsonify({"ok": False, "message": "Format data tidak valid."}), 400

    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({"ok": False, "message": "Username dan password wajib diisi."}), 400

    users = load_users()

    if username not in users:
        return jsonify({"ok": False, "message": "Username tidak ditemukan!"}), 404

    stored_hash = users[username]

    # Deteksi jika user lama masih simpan plaintext (sebelum Argon2id diterapkan)
    if not stored_hash.startswith('$argon2id'):
        return jsonify({
            "ok": False,
            "message": "Akun ini menggunakan format lama. Silakan daftar ulang."
        }), 400

    # Verifikasi dengan constant-time comparison (anti timing attack)
    if argon2id_verify(password.encode('utf-8'), stored_hash):
        return jsonify({
            "ok": True,
            "message": f"🔑 Akses Diterima! Selamat datang kembali, <strong>{username}</strong>."
        })
    else:
        return jsonify({"ok": False, "message": "Password salah! Akses ditolak."}), 401
