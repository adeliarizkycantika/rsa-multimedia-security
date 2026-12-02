# RSA Multimedia Security V6.0 — Final Release

Prototipe akademis untuk enkripsi hybrid lokal dan simulasi RSA. Bukan produk yang telah diaudit keamanan.

## Instalasi pada project sebelumnya (macOS)
1. Tutup aplikasi. Buka terminal di `/Applications/perkuliahan/kriptografi/tugas_RSA`.
2. Ekstrak ZIP di folder tersebut dengan `unzip -n ~/Downloads/RSA_Multimedia_V6.zip`. Opsi `-n` tidak menimpa file lama. Folder `rsa_app` dan launcher `main_v6.py` harus sejajar dengan `keys`, `documents`, `encrypted`, `decrypted`, `reports` dan `venv`.
3. `source venv/bin/activate`
4. `python -m pip install -r requirements_v6.txt`
5. `python -m compileall -q main_v6.py rsa_app`
6. `python -m unittest -v rsa_app.security.MediaTests rsa_app.security.ExtraTests`
7. `python main_v6.py`

Gunakan Python yang sudah memiliki Tkinter (cek `python -m tkinter`). Untuk instalasi baru buat virtual environment dengan `python3 -m venv venv`, aktifkan, lalu ikuti langkah 4–7. Tidak ada kunci atau data pengguna dalam ZIP. Aplikasi membuat folder data jika belum ada; buat kunci hanya jika belum memiliki pasangan RSA-3072 yang kompatibel. Jangan hapus private key lama atau membagikan password. Jangan pindahkan folder `rsa_app` secara terpisah.

## Penggunaan
- Teks langsung: ketik plaintext, enkripsi dengan public key, dekripsi dengan private key dan password, periksa IDENTIK, simpan hasil jika diperlukan. File teks TXT/CSV/JSON memakai dialog file.
- Gambar/audio/dokumen/video: pilih file asli (maksimal 10 MiB = 10.485.760 byte), enkripsi ke `.rsa`, dekripsi, periksa integritas, simpan dengan ekstensi asli. Gunakan nama output baru; aplikasi tidak menimpa file.
- Dekripsi file: pemulihan file `.rsa` lintas kategori. Verifikasi SHA-256: pilih file asli dan hasil pemulihan untuk membandingkan hash serta byte.
- Visualisasi RSA/AES: contoh p=61, q=53, e=17, M=65 memberi n=3233, phi=3120, d=2753, C=2790 dan M'=65. Ini hanya simulasi edukasi.
- Performa: jalankan 3 pengulangan per ukuran 1/2/5/8/10 MiB, ekspor `reports/benchmark_rsa_v55.csv` (atau nama baru). Pengukuran mencakup I/O dan pemuatan kunci; bukan waktu algoritma RSA murni.
- Uji keamanan: jalankan 24 pengujian, ekspor `reports/security_tests_v56.csv` (atau nama baru).
- Laporan PDF: pilih kedua CSV, validasi, ekspor `reports/laporan_rsa_v6.pdf`. CSV lama tetap kompatibel. Laporan tidak membuktikan keaslian CSV maupun keamanan universal.

## Struktur
`main_v6.py` adalah launcher. `rsa_app/application.py` mengatur navigasi; `dashboard.py` adalah UI dasar dan operasi file; `crypto.py` adalah backend kompatibel RSAFILE1/RSAPDF01; `*_workspace.py` adalah UI media; `visualization.py`, `performance.py`, `security.py`, `report.py`, `test_crypto.py` menyediakan edukasi, analisis, pengujian dan laporan. Tidak bergantung pada script versi lama. Simpan backup dan kunci di lokasi aman.

## Batasan & pengujian akhir
- RSA-OAEP SHA-256 membungkus kunci AES-256; AES-GCM mengenkripsi data dan nama file. SHA-256 untuk verifikasi tambahan. RSA tidak mengenkripsi seluruh file langsung. Kecocokan kunci belum terbukti hanya dari keberadaan dua file PEM.
- Preview gambar dibatasi 20 megapiksel; GIF menampilkan frame pertama. Audio waveform khusus PCM WAV, pemutaran bergantung codec sistem (macOS afplay). Salinan plaintext sementara audio dibersihkan saat berhenti normal, tetapi bisa tertinggal jika proses dihentikan paksa.
- Preview PDF halaman pertama via PyMuPDF; DOCX/video dibuka pada aplikasi eksternal setelah disimpan, tidak ada pemutar video internal. Ekstensi tidak membuktikan validitas format. File asli tidak dihapus atau dienkripsi di tempat.
- 24 tes backend dan 15 benchmark lulus pada Linux; sembilan jendela workspace berhasil dibuka; ekspor PDF tiga halaman berhasil diuji. Tidak ada audit keamanan; macOS, codec, pemilihan file native, serta keseluruhan alur media nyata perlu diuji oleh pengguna.
- Sebelum dikumpulkan: tes semua kategori dengan file nyata, salah password, batas ukuran, SHA-256 dan `cmp`; simpan screenshot dan laporan aktual. Jangan menyertakan folder keys, venv, plaintext pribadi, atau hasil dekripsi rahasia dalam ZIP pengumpulan.
