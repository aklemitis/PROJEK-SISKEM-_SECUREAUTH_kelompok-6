# SecureAuth — Argon2 Kustom

Sistem autentikasi web dengan **Argon2id implementasi sendiri** (tanpa library argon2 eksternal), password strength meter, dan auto suggestion.

## Struktur

```
secureauth/
├── app.py                      # Entry point Flask
├── requirements.txt
├── backend/
│   ├── argon2_custom.py        # Implementasi Argon2id kustom (pakai hashlib stdlib)
│   └── password_utils.py       # Strength meter + password generator
├── api/
│   └── routes.py               # Endpoint JSON API
└── frontend/
    ├── index.html
    ├── style.css
    └── script.js
```

## Cara jalanin di VS Code

1. Buka folder `secureauth` di VS Code.
2. Buat virtual environment (opsional tapi disarankan):
   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # Mac/Linux
   source venv/bin/activate
   ```
3. Install Flask:
   ```bash
   pip install -r requirements.txt
   ```
4. Jalankan:
   ```bash
   python app.py
   ```
5. Buka browser ke `http://127.0.0.1:5000`

## Endpoint API (JSON)

| Method | URL              | Body / Query                      | Fungsi |
|--------|------------------|-----------------------------------|--------|
| GET    | `/api/suggest`   | `?length=16`                      | Generate password kuat |
| POST   | `/api/strength`  | `{"password":"..."}`              | Cek kekuatan + preview hash Argon2 |
| POST   | `/api/register`  | `{"username":"...","password":"..."}` | Daftar (tolak jika lemah) |
| POST   | `/api/login`     | `{"username":"...","password":"..."}` | Login + verifikasi hash |
| GET    | `/api/users`     | -                                 | Lihat semua user + hash tersimpan |

## Tentang Argon2 Kustomnya

Ada di `backend/argon2_custom.py`. Mengikuti ide Argon2id (RFC 9106):
- Fungsi hash dasar pakai **BLAKE2b** (dari `hashlib` stdlib Python, bukan library Argon2).
- **Memory-hard**: bikin array blok 1 KB sebanyak `m_cost`, lalu mengisi tiap blok dari kombinasi blok sebelumnya & blok referensi (campuran data-independent + data-dependent — itu inti "id" di Argon2id).
- **Time cost (`t_cost`)**: berapa kali ulang lewat seluruh memori.
- **Salt acak** per password, output di-encode jadi string `$argon2id-custom$t=...,m=...$<salt>$<hash>`.
- Verifikasi pakai perbandingan konstan-waktu.

> ⚠️ Untuk tugas / edukasi. Jangan dipakai di produksi — pakai library `argon2-cffi` untuk dunia nyata.

## Aturan password

- **Lemah** (< 50): ditolak waktu daftar.
- **Sedang** (50–74): diterima.
- **Kuat** (≥ 75): diterima.

Faktor penilaian: panjang, kombinasi huruf besar/kecil/angka/simbol, variasi karakter, dan penalti pola umum (`123`, `qwerty`, `password`, dll).
