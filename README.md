# RSA Multimedia Security

![Version](https://img.shields.io/badge/version-6.0.0-2563eb) ![Python](https://img.shields.io/badge/Python-3-3776ab) ![RSA](https://img.shields.io/badge/RSA-3072_bit-2563eb) ![AES](https://img.shields.io/badge/AES-256_GCM-059669) ![GUI](https://img.shields.io/badge/GUI-Tkinter-475569)

**Hybrid multimedia encryption and interactive cryptography education.**

Aplikasi desktop berbasis Python untuk tugas mata kuliah Kriptografi. RSA-OAEP dengan SHA-256 melindungi kunci AES acak, sedangkan AES-256-GCM mengenkripsi data multimedia dan nama file. Seluruh operasi kriptografi berjalan secara lokal. Proyek ini merupakan prototipe akademis, bukan produk yang telah diaudit keamanannya.

## Features

- Enkripsi dan dekripsi teks langsung serta file multimedia hingga **10 MiB (10.485.760 byte)**.
- Workspace teks, gambar, audio, dokumen, dan video, dengan preview sesuai format yang didukung.
- Verifikasi integritas SHA-256 dan perbandingan byte dengan file asli.
- Simulasi matematika RSA dan diagram konseptual enkripsi hybrid.
- Benchmark ukuran 1, 2, 5, 8, dan 10 MiB dengan ekspor CSV.
- Security Testing Center dengan 24 skenario pengujian.
- Report Generator PDF berdasarkan CSV benchmark dan pengujian keamanan.
- Private key PEM terlindungi password, serta pencegahan penimpaan file.

## Supported formats

| Category | Extensions | Preview |
| --- | --- | --- |
| Text | TXT, CSV, JSON | Teks langsung; file teks melalui dialog |
| Image | JPG, JPEG, PNG, GIF, BMP, WEBP | Gambar asli dan hasil pemulihan |
| Audio | MP3, WAV, M4A, AAC, FLAC, OGG | PCM WAV waveform; playback bergantung codec |
| Document | PDF, DOCX | Halaman pertama PDF; DOCX via aplikasi eksternal |
| Video | MP4, MOV | Aplikasi eksternal setelah penyimpanan |

## Architecture

```mermaid
flowchart TD
    UI[Dashboard dan workspace] --> E[Backend kriptografi]
    P[File asli dan nama file] --> AES[AES-256-GCM]
    K[Kunci AES acak 256-bit] --> AES
    K --> RSA[RSA-OAEP SHA-256]
    PUB[Public key RSA-3072] --> RSA
    N[Nonce acak 96-bit] --> AES
    RSA --> C[Container RSAFILE1]
    N --> C
    AES --> C
    E -.-> AES
    E -.-> RSA
    C --> D[Dekripsi dan autentikasi GCM]
    PRIV[Private key RSA] --> D
    D --> O[File dipulihkan]
    P --> V[Verifikasi SHA-256 dan byte]
    O --> V
```

Diagram konseptual: RSA hanya membungkus kunci AES, bukan seluruh file. Container `.rsa` menyimpan header, kunci AES terbungkus RSA, nonce, ciphertext, dan tag autentikasi GCM. Header digunakan sebagai associated data. SHA-256 untuk membandingkan hasil pemulihan dengan file asli, bukan pengganti autentikasi GCM atau tanda tangan digital.

## Getting started

Prasyarat: Git dan Python 3 yang kompatibel dengan dependensi di `requirements_v6.txt`, dengan Tkinter tersedia. Panduan berikut ditujukan untuk macOS dengan shell zsh/bash.

```bash
git clone https://github.com/adeliarizkycantika/rsa-multimedia-security.git
cd rsa-multimedia-security
python3 -m venv venv
source venv/bin/activate
python -m tkinter
```

Tutup jendela tes Tkinter, lalu jalankan:

```bash
python -m pip install -r requirements_v6.txt
python main_v6.py
```

Jika Tkinter belum tersedia, pasang dukungan Tk sesuai distribusi dan versi Python yang dipakai. Pada macOS, pemutaran audio memanfaatkan `afplay` bawaan sistem.

Aplikasi akan membuat folder data lokal yang diperlukan. Buat pasangan kunci RSA jika belum memiliki kunci yang kompatibel. Simpan private key dan password secara aman; jangan mengunggahnya ke GitHub.

## Usage

1. Buka menu **Buat kunci RSA** jika belum mempunyai pasangan kunci.
2. Pilih kategori media, lalu masukkan teks atau pilih file asli.
3. Enkripsi menggunakan public key dan simpan hasil `.rsa`.
4. Dekripsi menggunakan private key yang sesuai dan password.
5. Periksa status integritas dan simpan hasil dengan ekstensi asli.
6. Gunakan **Verifikasi SHA-256** untuk membandingkan file asli dan file hasil jika diperlukan.

### RSA educational simulation

Contoh RSA textbook: `p=61`, `q=53`, `e=17`, `M=65` menghasilkan `n=3233`, `phi=3120`, `d=2753`, `C=2790`, dan hasil dekripsi `65`. Simulasi ini terpisah dari enkripsi multimedia sebenarnya dan tidak aman untuk data nyata.

## Project structure

```text
rsa-multimedia-security/
├── main_v6.py
├── requirements_v6.txt
├── README.md
├── .gitignore
└── rsa_app/
    ├── __init__.py
    ├── application.py
    ├── dashboard.py
    ├── crypto.py
    ├── text_workspace.py
    ├── image_workspace.py
    ├── audio_workspace.py
    ├── file_workspace.py
    ├── visualization.py
    ├── performance.py
    ├── security.py
    ├── report.py
    └── test_crypto.py
```

Folder `keys/`, `documents/`, `encrypted/`, `decrypted/`, `reports/`, dan `venv/` adalah data lokal yang tidak dipublikasikan.

## Testing & performance

```bash
python -m compileall -q main_v6.py rsa_app
python -m unittest -v rsa_app.security.MediaTests rsa_app.security.ExtraTests
```

Target: 24 pengujian lulus. Pengujian mencakup pemulihan byte, batas ukuran, password atau kunci salah, manipulasi ciphertext, dan perlindungan penimpaan. Tes DOCX/MP4/MOV sintetis memeriksa pemulihan byte, bukan kemampuan membuka format media nyata.

Untuk benchmark, buka **Performa** dan jalankan tiga pengulangan per ukuran (15 percobaan). Ekspor CSV, kemudian jalankan **Uji keamanan** dan ekspor CSV kedua. Masukkan keduanya ke **Laporan PDF**. Pengukuran meliputi operasi backend serta I/O dan pemuatan kunci; bukan waktu RSA murni. Gunakan hasil aktual dari perangkat yang diuji, bukan angka ilustrasi.

## Security notes & limitations

- Batas file 10 MiB; ekstensi yang diterima bukan bukti validitas isi file.
- Preview gambar dibatasi 20 megapiksel; GIF hanya menampilkan frame pertama, namun seluruh byte asli dienkripsi.
- Waveform audio khusus PCM WAV. Playback bergantung pada codec sistem. Salinan plaintext sementara audio dapat tertinggal jika aplikasi dihentikan paksa.
- Preview PDF hanya halaman pertama. Tidak tersedia pemutar video internal.
- File asli tidak dihapus dan tidak dienkripsi di tempat.
- Jangan publikasikan private key, password, data pribadi, ciphertext sensitif, atau laporan yang mengandung informasi perangkat pribadi.
- Kelulusan tes tidak sama dengan audit keamanan. Uji seluruh alur media pada perangkat sendiri sebelum menyatakan aplikasi siap.

## Technology stack

Python, Tkinter, Cryptography, Pillow, PyMuPDF, ReportLab, hashlib, unittest.

## References

- [CrypTool Online – RSA Visual](https://www.cryptool.org/en/cto/rsa-visual/)
- [RFC 8017 – PKCS #1: RSA Cryptography Specifications](https://www.rfc-editor.org/rfc/rfc8017)
- [NIST SP 800-38D – Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Cryptography documentation](https://cryptography.io/en/latest/)

## Project status

V6.0 — versi final pengembangan untuk kebutuhan akademis. Perbaikan berikutnya difokuskan pada bug, validasi, dan dokumentasi.
