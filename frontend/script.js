// ===== Tab switching =====
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById(tab.dataset.tab).classList.add('active');
  });
});

// ===== Show/hide password =====
document.querySelectorAll('.toggle-eye').forEach(btn => {
  btn.addEventListener('click', () => {
    const el = document.getElementById(btn.dataset.target);
    el.type = el.type === 'password' ? 'text' : 'password';
  });
});

// ===== Element refs =====
const regPwd = document.getElementById('reg-password');
const askBox = document.getElementById('ask-suggested');
const meterEl = document.getElementById('meter');
const meterFill = document.getElementById('meter-fill');
const meterLabel = document.getElementById('meter-label');
const meterScore = document.getElementById('meter-score');
const meterWarning = document.getElementById('meter-warning');

let mode = 'suggested';   // 'suggested' atau 'own'
let lastAllowed = false;  // boleh daftar?

// ===== Ambil password saran dari server =====
async function fetchSuggestion() {
  regPwd.value = '';
  regPwd.placeholder = 'Memuat password saran...';
  try {
    const r = await fetch('/api/suggest?length=16');
    const data = await r.json();
    regPwd.value = data.password;
    regPwd.type = 'text';
    askBox.hidden = false;
    meterEl.hidden = true;
    lastAllowed = true; // password saran selalu kuat
  } catch (e) {
    regPwd.placeholder = 'Gagal memuat saran, isi manual';
  }
}

// ===== Mode: pakai password saran =====
document.getElementById('btn-use-suggested').addEventListener('click', () => {
  mode = 'suggested';
  askBox.hidden = true;
  meterEl.hidden = true;
  lastAllowed = true;
});

// ===== Mode: isi sendiri =====
document.getElementById('btn-own-password').addEventListener('click', () => {
  mode = 'own';
  askBox.hidden = true;
  regPwd.value = '';
  regPwd.type = 'password';
  regPwd.placeholder = 'Masukkan password kamu';
  regPwd.focus();
  meterEl.hidden = false;
  resetMeter();
});

document.getElementById('btn-refresh-suggested').addEventListener('click', fetchSuggestion);

// ===== Input password manual → cek kekuatan =====
let strengthTimer = null;
regPwd.addEventListener('input', () => {
  if (mode !== 'own') return;
  clearTimeout(strengthTimer);
  strengthTimer = setTimeout(() => checkStrength(regPwd.value), 200);
});

function resetMeter() {
  meterFill.style.width = '0%';
  meterLabel.textContent = '-';
  meterScore.textContent = '';
  meterWarning.textContent = '';
  meterWarning.className = 'meter-warning';
  lastAllowed = false;
}

function classifyLevel(pwd) {
  if (pwd.length < 8) {
    return {
      level: 'lemah',
      color: '#ef4444',
      score: Math.min(30, pwd.length * 4),
      message: 'Password kurang dari 8 karakter. Lemah, tidak boleh dipakai.',
      allowed: false,
    };
  }
  let variety = 0;
  if (/[a-z]/.test(pwd)) variety++;
  if (/[A-Z]/.test(pwd)) variety++;
  if (/[0-9]/.test(pwd)) variety++;
  if (/[^A-Za-z0-9]/.test(pwd)) variety++;

  if (pwd.length >= 12 && variety >= 3) {
    return {
      level: 'kuat',
      color: '#22c55e',
      score: Math.min(100, 70 + pwd.length),
      message: 'Password kuat. Aman dipakai.',
      allowed: true,
    };
  }

  return {
    level: 'sedang',
    color: '#fbbf24',
    score: 40 + variety * 8,
    message: 'Password sedang. Boleh dipakai, tapi lebih baik tambah panjang & variasi karakter.',
    allowed: true,
  };
}

async function checkStrength(pwd) {
  if (!pwd) {
    resetMeter();
    return;
  }
  const info = classifyLevel(pwd);
  meterFill.style.width = info.score + '%';
  meterFill.style.background = info.color;
  meterLabel.textContent = 'Kekuatan: ' + info.level.toUpperCase();
  meterLabel.style.color = info.color;
  meterScore.textContent = info.score + '/100';
  meterWarning.textContent = info.message;
  meterWarning.className = 'meter-warning lvl-' + info.level;
  lastAllowed = info.allowed;
}

// ===== Register =====
document.getElementById('btn-register').addEventListener('click', async () => {
  const username = document.getElementById('reg-username').value.trim();
  const password = regPwd.value;
  const resEl = document.getElementById('reg-result');
  resEl.className = 'result';

  // 1. Validasi Input Kosong
  if (!username || !password) {
    resEl.className = 'result err';
    resEl.textContent = 'Username dan password wajib diisi.';
    return;
  }

  // 2. Validasi Kekuatan Password secara Real-time sebelum dikirim
  if (mode === 'own') {
    const info = classifyLevel(password);
    if (!info.allowed) {
      resEl.className = 'result err';
      resEl.textContent = 'Password masih LEMAH. Perkuat dulu atau pakai password saran.';
      return;
    }
  }

  try {
    resEl.textContent = 'Memproses pendaftaran...';
    
    const r = await fetch('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });

    // Pastikan response dari server kembali dengan status OK (200-299)
    if (!r.ok) {
      throw new Error(`Server bermasalah (Status: ${r.status})`);
    }

    const data = await r.json();
    if (data.ok) {
      resEl.className = 'result ok';
      resEl.innerHTML = `${data.message}`;
      
      // Reset form setelah berhasil daftar
      document.getElementById('reg-username').value = '';
      fetchSuggestion(); // Ambil saran password baru untuk pendaftaran berikutnya
    } else {
      resEl.className = 'result err';
      resEl.textContent = data.message;
    }
  } catch (e) {
    // Menangkap error jika backend Flask crash atau mati
    resEl.className = 'result err';
    resEl.textContent = 'Gagal terhubung ke server. Pastikan API Flask Anda berjalan dengan benar.';
    console.error(e);
  }
});

// ===== Login =====
document.getElementById('btn-login').addEventListener('click', async () => {
  const username = document.getElementById('log-username').value.trim();
  const password = document.getElementById('log-password').value;
  const resEl = document.getElementById('log-result');

  if (!username || !password) {
    resEl.className = 'result err';
    resEl.textContent = 'Username dan password wajib diisi.';
    return;
  }

  try {
    resEl.textContent = 'Memverifikasi kredensial...';
    
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    
    if (!r.ok && r.status !== 401 && r.status !== 404) {
      throw new Error(`Server error: ${r.status}`);
    }

    const data = await r.json();
    if (data.ok) {
      resEl.className = 'result ok';
      resEl.innerHTML = `${data.message}`;
      document.getElementById('log-username').value = '';
      document.getElementById('log-password').value = '';
    } else {
      resEl.className = 'result err';
      resEl.textContent = data.message;
    }
  } catch (e) {
    resEl.className = 'result err';
    resEl.textContent = 'Gagal terhubung ke server. Pastikan API Flask berjalan. Error: ' + e.message;
    console.error('Login error:', e);
  }
});

// ===== Auto-fetch saran saat halaman dibuka =====
fetchSuggestion();