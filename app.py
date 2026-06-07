"""
SecureAuth - entry point Flask.
Jalankan: python app.py
Lalu buka http://127.0.0.1:5000
"""

import os
from flask import Flask, send_from_directory
from api.routes import api_bp

# Memastikan Flask berjalan di direktori tempat app.py berada
os.chdir(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__, static_folder="frontend", static_url_path="")

# Daftarkan blueprint API backend
app.register_blueprint(api_bp)


@app.route("/")
def index():
    return send_from_directory("frontend", "index.html")


if __name__ == "__main__":
    # Menggunakan host 0.0.0.0 agar bisa diakses lewat HP juga nanti
    app.run(debug=True, host="0.0.0.0", port=5000)