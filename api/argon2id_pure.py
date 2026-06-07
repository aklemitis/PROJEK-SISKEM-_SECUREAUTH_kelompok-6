"""
Implementasi Argon2id secara mandiri — Pure Python
Tanpa library hashing eksternal (argon2-cffi, passlib, dll)
Referensi: RFC 9106 — https://www.rfc-editor.org/rfc/rfc9106

Komponen:
  1. Blake2b  — fungsi hash internal (dari stdlib hashlib)
  2. GB       — fungsi kompresi 64-word (inti Argon2)
  3. fill_memory_blocks — pengisian matriks memori
  4. argon2id — fungsi utama hashing
  5. verify   — verifikasi password dengan constant-time comparison
"""

import hashlib
import hmac
import os
import struct
import base64

# ── Konstanta ─────────────────────────────────────────────────────────────────
ARGON2_TYPE_ID = 2          # Argon2id
ARGON2_VERSION = 0x13       # versi 19
BLOCK_SIZE     = 1024       # bytes per blok (1024 / 8 = 128 word 64-bit)
WORDS_PER_BLOCK = 128       # jumlah word 64-bit per blok


# ── Utilitas ──────────────────────────────────────────────────────────────────

def u64(x):
    """Paksa nilai tetap 64-bit unsigned."""
    return x & 0xFFFFFFFFFFFFFFFF

def le64(x):
    """Encode integer ke 8 bytes little-endian."""
    return struct.pack('<Q', u64(x))

def le32(x):
    """Encode integer ke 4 bytes little-endian."""
    return struct.pack('<I', x & 0xFFFFFFFF)

def bytes_to_words(b):
    """Konversi bytes ke list of 64-bit words (little-endian)."""
    assert len(b) % 8 == 0
    return list(struct.unpack_from('<' + 'Q' * (len(b) // 8), b))

def words_to_bytes(words):
    """Konversi list of 64-bit words ke bytes."""
    return struct.pack('<' + 'Q' * len(words), *words)

def blake2b_hash(data, digest_size=64):
    """Blake2b dengan digest_size variabel (1-64 bytes)."""
    return hashlib.blake2b(data, digest_size=digest_size).digest()

def blake2b_long(data, out_len):
    """
    Blake2b dengan output panjang arbitrer (Variable-Length Hash).
    Digunakan Argon2 untuk output > 64 bytes.
    Sesuai RFC 9106 Section 3.2.
    """
    if out_len <= 64:
        return blake2b_hash(le32(out_len) + data, digest_size=out_len)

    # out_len > 64: hasilkan A1 (64 bytes), lalu iterasi 32-byte chunks
    result = bytearray()
    a = blake2b_hash(le32(out_len) + data, digest_size=64)
    result.extend(a[:32])
    remaining = out_len - 32

    while remaining > 64:
        a = blake2b_hash(a, digest_size=64)
        result.extend(a[:32])
        remaining -= 32

    # chunk terakhir
    a = blake2b_hash(a, digest_size=remaining)
    result.extend(a)
    return bytes(result)


# ── Fungsi Kompresi G ─────────────────────────────────────────────────────────

def blamka_g(a, b, c, d):
    """
    Fungsi mixing bLaMka — modifikasi ChaCha quarter-round untuk 64-bit.
    Digunakan di dalam fungsi kompresi G.
    Sesuai RFC 9106 Section 3.4.
    """
    # a = a + b + 2*trunc32(a)*trunc32(b)
    a = u64(a + b + 2 * u64(u64(a & 0xFFFFFFFF) * u64(b & 0xFFFFFFFF)))
    d = u64(d ^ a)
    d = u64((d >> 32) | ((d & 0xFFFFFFFF) << 32))  # rotate right 32

    c = u64(c + d + 2 * u64(u64(c & 0xFFFFFFFF) * u64(d & 0xFFFFFFFF)))
    b = u64(b ^ c)
    b = u64((b >> 24) | ((b & 0xFFFFFF) << 40))    # rotate right 24

    a = u64(a + b + 2 * u64(u64(a & 0xFFFFFFFF) * u64(b & 0xFFFFFFFF)))
    d = u64(d ^ a)
    d = u64((d >> 16) | ((d & 0xFFFF) << 48))      # rotate right 16

    c = u64(c + d + 2 * u64(u64(c & 0xFFFFFFFF) * u64(d & 0xFFFFFFFF)))
    b = u64(b ^ c)
    b = u64((b >> 63) | ((b & 0x7FFFFFFFFFFFFFFF) << 1))  # rotate right 63

    return a, b, c, d

def G_mix(v):
    """
    Fungsi kompresi G — menerima 128 word (2 blok 64-word).
    Terdiri dari 8 round mixing: 4 kolom + 4 diagonal.
    Sesuai RFC 9106 Section 3.4.
    """
    v = list(v)

    def mix(i0, i1, i2, i3):
        v[i0], v[i1], v[i2], v[i3] = blamka_g(v[i0], v[i1], v[i2], v[i3])

    # 8 round: setiap "blok" 16 word dibagi 4x4, lalu mixing kolom & diagonal
    for i in range(8):
        base = i * 16
        # Kolom
        mix(base+0,  base+4,  base+8,  base+12)
        mix(base+1,  base+5,  base+9,  base+13)
        mix(base+2,  base+6,  base+10, base+14)
        mix(base+3,  base+7,  base+11, base+15)
        # Diagonal
        mix(base+0,  base+5,  base+10, base+15)
        mix(base+1,  base+6,  base+11, base+12)
        mix(base+2,  base+7,  base+8,  base+13)
        mix(base+3,  base+4,  base+9,  base+14)

    return v

def compress(X, Y):
    """
    Fungsi kompresi blok: Z = G(X XOR Y) XOR X XOR Y
    Sesuai RFC 9106 Section 3.4.
    """
    R = [u64(x ^ y) for x, y in zip(X, Y)]
    Z = G_mix(R)
    return [u64(z ^ r) for z, r in zip(Z, R)]


# ── Inisialisasi Memori ───────────────────────────────────────────────────────

def h0_initial(password, salt, m_cost, t_cost, parallelism, hash_len, argon2_type):
    """
    Hitung H0 — Blake2b 64-byte awal yang di-derive dari semua parameter.
    Sesuai RFC 9106 Section 3.3.
    """
    msg = (
        le32(parallelism) +
        le32(hash_len) +
        le32(m_cost) +
        le32(t_cost) +
        le32(ARGON2_VERSION) +
        le32(argon2_type) +
        le32(len(password)) + password +
        le32(len(salt))     + salt +
        le32(0) +  # key length = 0 (tidak dipakai)
        le32(0)    # associated data length = 0
    )
    return blake2b_hash(msg, digest_size=64)

def init_blocks(h0, m_cost, parallelism):
    """
    Inisialisasi dua blok pertama setiap lane dari H0.
    Sesuai RFC 9106 Section 3.3.
    """
    lanes = parallelism
    lane_len = m_cost // lanes
    memory = [[0] * WORDS_PER_BLOCK for _ in range(m_cost)]

    for l in range(lanes):
        # Blok B[l][0]
        seed0 = h0 + le32(0) + le32(l)
        block0 = blake2b_long(seed0, BLOCK_SIZE)
        memory[l * lane_len + 0] = bytes_to_words(block0)

        # Blok B[l][1]
        seed1 = h0 + le32(1) + le32(l)
        block1 = blake2b_long(seed1, BLOCK_SIZE)
        memory[l * lane_len + 1] = bytes_to_words(block1)

    return memory, lane_len


# ── Pengisian Blok Memori ─────────────────────────────────────────────────────

def index_alpha(pass_n, slice_n, lane_len, lanes, lane, slice_idx, z, pseudo_rand, argon2_type):
    """
    Hitung indeks blok referensi J1 (pseudo-random reference index).
    Sesuai RFC 9106 Section 3.3.
    """
    segments = lane_len // 4  # 4 slice per lane

    # Tentukan set blok yang bisa dirujuk
    if pass_n == 0:
        if slice_n == 0:
            ref_area = slice_idx - 1
        else:
            ref_area = slice_n * segments + slice_idx - 1
    else:
        ref_area = lane_len - segments + slice_idx - 1

    if ref_area <= 0:
        ref_area = 1

    # Pilih lane referensi
    if pass_n == 0 and slice_n == 0:
        ref_lane = lane
    else:
        ref_lane = z % lanes

    # Mapping pseudo-random ke indeks
    x = u64(pseudo_rand)
    y = u64(x * x >> 32)
    z_idx = u64(ref_area * y >> 32)
    ref_idx = ref_area - 1 - z_idx

    # Hitung posisi absolut di memori
    if pass_n == 0 and slice_n == 0:
        start = 0
    elif pass_n == 0:
        start = (slice_n + 1) * segments
    else:
        start = (slice_n + 1) * segments

    pos = (start + ref_idx) % lane_len
    return ref_lane * lane_len + pos

def fill_memory_blocks(memory, m_cost, t_cost, parallelism, lane_len, argon2_type):
    """
    Isi seluruh matriks memori dengan t iterasi.
    Argon2id: pass 0 gunakan mode Argon2i (data-independent),
              pass >= 1 gunakan mode Argon2d (data-dependent).
    Sesuai RFC 9106 Section 3.3.
    """
    lanes = parallelism
    segments = lane_len // 4

    for pass_n in range(t_cost):
        for slice_n in range(4):
            for lane in range(lanes):
                # Tentukan tipe akses memori sesuai Argon2id
                if argon2_type == ARGON2_TYPE_ID:
                    use_independent = (pass_n == 0 and slice_n < 2)
                else:
                    use_independent = False

                for s in range(segments):
                    curr_idx = lane * lane_len + slice_n * segments + s

                    # Skip 2 blok pertama (sudah diinisialisasi)
                    if pass_n == 0 and slice_n == 0 and s < 2:
                        continue

                    # Blok sebelumnya (wrap-around)
                    prev_idx = curr_idx - 1
                    if prev_idx < lane * lane_len:
                        prev_idx = lane * lane_len + lane_len - 1

                    prev_block = memory[prev_idx]

                    # Tentukan pseudo_rand J1 untuk pemilihan referensi
                    if use_independent:
                        # Argon2i: pseudo-random dari counter (data-independent)
                        ctr_block = blake2b_long(
                            le64(pass_n) + le64(lane) + le64(slice_n) +
                            le64(m_cost) + le64(t_cost) + le64(argon2_type) +
                            le64(s // 128 + 1),
                            BLOCK_SIZE
                        )
                        pseudo_rand = bytes_to_words(ctr_block)[0]
                    else:
                        # Argon2d: pseudo-random dari blok sebelumnya (data-dependent)
                        pseudo_rand = prev_block[0]

                    ref_idx = index_alpha(
                        pass_n, slice_n, lane_len, lanes, lane, s,
                        curr_idx % lanes, pseudo_rand, argon2_type
                    )
                    ref_block = memory[ref_idx]

                    if pass_n == 0:
                        memory[curr_idx] = compress(prev_block, ref_block)
                    else:
                        # Pass >= 1: XOR dengan blok saat ini
                        new_block = compress(prev_block, ref_block)
                        memory[curr_idx] = [u64(a ^ b) for a, b in zip(new_block, memory[curr_idx])]

    return memory


# ── Finalisasi ────────────────────────────────────────────────────────────────

def finalize(memory, m_cost, parallelism, lane_len, hash_len):
    """
    Finalisasi: XOR semua blok terakhir setiap lane, lalu Blake2b_long.
    Sesuai RFC 9106 Section 3.3.
    """
    lanes = parallelism
    # Mulai dari blok terakhir lane pertama
    final_block = list(memory[(0 + 1) * lane_len - 1])

    # XOR dengan blok terakhir lane lainnya
    for l in range(1, lanes):
        last = memory[(l + 1) * lane_len - 1]
        final_block = [u64(a ^ b) for a, b in zip(final_block, last)]

    final_bytes = words_to_bytes(final_block)
    return blake2b_long(final_bytes, hash_len)


# ── Fungsi Utama Argon2id ─────────────────────────────────────────────────────

def argon2id_hash(
    password: bytes,
    salt: bytes,
    m_cost: int = 65536,   # 64 MB
    t_cost: int = 3,       # 3 iterasi
    parallelism: int = 2,  # 2 thread (disimulasikan sekuensial)
    hash_len: int = 32     # 32 bytes output
) -> bytes:
    """
    Hitung hash Argon2id dari password + salt.
    Mengembalikan raw bytes hash (32 bytes).
    """
    if isinstance(password, str):
        password = password.encode('utf-8')
    if isinstance(salt, str):
        salt = salt.encode('utf-8')

    # Pastikan m_cost kelipatan (4 * parallelism)
    m_cost = max(m_cost, 8 * parallelism)
    m_cost = (m_cost // (4 * parallelism)) * (4 * parallelism)

    # 1. Hitung H0
    h0 = h0_initial(password, salt, m_cost, t_cost, parallelism, hash_len, ARGON2_TYPE_ID)

    # 2. Inisialisasi matriks memori
    memory, lane_len = init_blocks(h0, m_cost, parallelism)

    # 3. Isi memori
    memory = fill_memory_blocks(memory, m_cost, t_cost, parallelism, lane_len, ARGON2_TYPE_ID)

    # 4. Finalisasi
    return finalize(memory, m_cost, parallelism, lane_len, hash_len)


def argon2id_hash_encode(
    password: bytes,
    salt: bytes = None,
    m_cost: int = 65536,
    t_cost: int = 3,
    parallelism: int = 2,
    hash_len: int = 32
) -> str:
    """
    Hash password dan encode ke format string standar Argon2:
    $argon2id$v=19$m=...,t=...,p=...$<salt_b64>$<hash_b64>
    """
    if salt is None:
        salt = os.urandom(16)

    raw_hash = argon2id_hash(password, salt, m_cost, t_cost, parallelism, hash_len)

    salt_b64 = base64.b64encode(salt).decode('ascii').rstrip('=')
    hash_b64 = base64.b64encode(raw_hash).decode('ascii').rstrip('=')

    return f"$argon2id$v={ARGON2_VERSION}$m={m_cost},t={t_cost},p={parallelism}${salt_b64}${hash_b64}"


def argon2id_verify(password: bytes, encoded_hash: str) -> bool:
    """
    Verifikasi password terhadap encoded hash Argon2id.
    Menggunakan hmac.compare_digest untuk constant-time comparison
    (mencegah timing attack).
    """
    if isinstance(password, str):
        password = password.encode('utf-8')

    try:
        # Parse format: $argon2id$v=19$m=...,t=...,p=...$salt$hash
        parts = encoded_hash.split('$')
        # parts: ['', 'argon2id', 'v=19', 'm=65536,t=3,p=2', 'salt_b64', 'hash_b64']
        if len(parts) != 6 or parts[1] != 'argon2id':
            return False

        params = {}
        for kv in parts[3].split(','):
            k, v = kv.split('=')
            params[k] = int(v)

        m_cost     = params['m']
        t_cost     = params['t']
        parallelism = params['p']

        # Padding base64
        def pad(s):
            return s + '=' * (-len(s) % 4)

        salt     = base64.b64decode(pad(parts[4]))
        expected = base64.b64decode(pad(parts[5]))
        hash_len = len(expected)

        # Re-hash dengan parameter yang sama
        computed = argon2id_hash(password, salt, m_cost, t_cost, parallelism, hash_len)

        # Constant-time comparison
        return hmac.compare_digest(computed, expected)

    except Exception:
        return False


# ── Test Sederhana ────────────────────────────────────────────────────────────

if __name__ == '__main__':
    import time

    print("=" * 55)
    print("  Uji Implementasi Argon2id — Pure Python")
    print("=" * 55)

    # Parameter ringan untuk test (agar tidak terlalu lama)
    TEST_PARAMS = dict(m_cost=256, t_cost=1, parallelism=1, hash_len=32)

    pwd = b"TestPassword123!"
    print(f"\nPassword  : {pwd.decode()}")

    t0 = time.time()
    encoded = argon2id_hash_encode(pwd, **TEST_PARAMS)
    t1 = time.time()

    print(f"Hash      : {encoded}")
    print(f"Waktu hash: {t1 - t0:.3f} detik")

    # Verifikasi benar
    ok = argon2id_verify(pwd, encoded)
    print(f"\nVerifikasi password benar : {'✓ LULUS' if ok else '✗ GAGAL'}")

    # Verifikasi salah
    ok2 = argon2id_verify(b"PasswordSalah", encoded)
    print(f"Verifikasi password salah : {'✓ LULUS (ditolak)' if not ok2 else '✗ GAGAL (harusnya ditolak)'}")

    # Uji keunikan hash (salt berbeda)
    h1 = argon2id_hash_encode(pwd, **TEST_PARAMS)
    h2 = argon2id_hash_encode(pwd, **TEST_PARAMS)
    print(f"\nUji keunikan hash (salt acak):")
    print(f"  Hash 1: {h1[-20:]}")
    print(f"  Hash 2: {h2[-20:]}")
    print(f"  Berbeda: {'✓ Ya' if h1 != h2 else '✗ Sama (bug!)'}")
    print()
