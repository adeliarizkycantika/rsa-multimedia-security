"""RSA Multimedia Security V6.0 — category-first media selection."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from pathlib import Path
import hashlib
import time
from cryptography.exceptions import InvalidTag
from .crypto import (generate_keys, encrypt_file, encrypt_text, decrypt_data,
                           save_restored, MAX_FILE_SIZE, FILE_TYPES, GROUPS)

BASE = Path(__file__).resolve().parent.parent
KEYS, DOCS, ENC, DEC = (BASE / name for name in ('keys', 'documents', 'encrypted', 'decrypted'))
C = dict(bg='#0B1220', sidebar='#101A2C', panel='#142136', edge='#26364E',
         text='#F1F5FB', muted='#A1B2C9', blue='#3678ED', hover='#2563D5',
         teal='#36D5B0', amber='#F3C776', red='#FF8795', log='#0D1728')
FONT = 'Helvetica'


def normalize_extension(file_path, extension):
    path = Path(file_path)
    name = path.name
    while name.lower().endswith(extension.lower()):
        name = name[:-len(extension)]
    if not name.strip(' .'):
        raise ValueError('Nama file tidak valid.')
    return path.with_name(name + extension)


def format_size(size):
    if size >= 1024 ** 2:
        return f'{size / 1024 ** 2:.2f} MiB'
    if size >= 1024:
        return f'{size / 1024:.2f} KiB'
    return f'{size:,} byte'


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''):
            digest.update(block)
    return digest.hexdigest()


def verify_files(first, second):
    """Return both SHA-256 digests and whether all bytes are identical."""
    first, second = Path(first), Path(second)
    a, b = sha256_file(first), sha256_file(second)
    identical = True
    with first.open('rb') as f, second.open('rb') as g:
        while True:
            x, y = f.read(65536), g.read(65536)
            if x != y:
                identical = False
                break
            if not x:
                break
    return a, b, identical and a == b


class Dashboard:
    def __init__(self, root):
        self.root = root
        for folder in (KEYS, DOCS, ENC, DEC):
            folder.mkdir(exist_ok=True)
        root.title('RSA Multimedia Security | V6.0')
        root.configure(bg=C['bg'])
        # Fit the current screen instead of assuming a large monitor.
        width = min(1200, max(820, root.winfo_screenwidth() - 100))
        height = min(800, max(650, root.winfo_screenheight() - 105))
        root.geometry(f'{width}x{height}')
        root.minsize(820, 650)
        self.status = tk.StringVar(value='Siap digunakan')
        self.key_status = tk.StringVar()
        self.key_folder = KEYS
        self.last_result = tk.StringVar(value='Belum ada operasi pada sesi ini')
        self.style = ttk.Style(root)
        if 'clam' in self.style.theme_names():
            self.style.theme_use('clam')
        self.setup_styles()
        self.build()
        self.refresh_keys()
        self.log('INFO', 'Workspace siap. Semua operasi berjalan secara lokal.')
        self.log('INFO', 'RSA-3072 / OAEP-SHA-256 / AES-256-GCM')

    def setup_styles(self):
        for name, normal, hover, fg in (
            ('Primary', C['blue'], C['hover'], '#FFFFFF'),
            ('Secondary', '#233650', '#304969', C['text']),
            ('Nav', C['sidebar'], '#243750', C['text']),
            ('Media', '#233650', '#3678ED', C['text']),
        ):
            style = name + '.TButton'
            self.style.configure(style, background=normal, foreground=fg,
                                 font=(FONT, 11, 'bold'), padding=(9, 5) if name in ('Nav', 'Media') else (10, 6),
                                 borderwidth=1, relief='flat',
                                 lightcolor=normal, darkcolor=normal,
                                 bordercolor=normal, focuscolor=C['teal'], anchor='center')
            self.style.map(style, background=[('pressed', hover), ('active', hover)],
                           foreground=[('disabled', C['muted'])])
        self.style.configure('Vertical.TScrollbar', background=C['edge'],
                             troughcolor=C['log'], bordercolor=C['log'], arrowsize=12)

    def label(self, parent, text='', size=11, color=None, bold=False, bg=None, **kw):
        return tk.Label(parent, text=text, font=(FONT, size, 'bold' if bold else 'normal'),
                        bg=bg or parent.cget('bg'), fg=color or C['text'],
                        anchor='w', justify='left', **kw)

    def frame(self, parent, bg=None, border=False):
        return tk.Frame(parent, bg=bg or C['panel'],
                        highlightthickness=1 if border else 0,
                        highlightbackground=C['edge'])

    def button(self, parent, text, command, style='Secondary'):
        return ttk.Button(parent, text=text, command=command, style=style + '.TButton')

    def build(self):
        shell = self.frame(self.root, C['bg'])
        shell.pack(fill='both', expand=True)
        shell.columnconfigure(1, weight=1)
        shell.rowconfigure(0, weight=1)
        side = self.frame(shell, C['sidebar'])
        side.grid(row=0, column=0, sticky='ns')
        side.configure(width=212)
        side.pack_propagate(False)
        brand = self.frame(side, C['sidebar'])
        brand.pack(fill='x', padx=18, pady=(14, 10))
        logo = tk.Canvas(brand, width=44, height=44, bg=C['sidebar'], highlightthickness=0)
        logo.pack(anchor='w', pady=(0, 9))
        logo.create_rectangle(2, 2, 42, 42, fill=C['blue'], outline='')
        logo.create_arc(14, 9, 30, 29, start=0, extent=180, style='arc', outline='white', width=3)
        logo.create_rectangle(12, 20, 32, 34, fill='white', outline='white')
        logo.create_oval(20, 24, 24, 28, fill=C['blue'], outline='')
        self.label(brand, 'RSA MEDIA', 19, bold=True).pack(anchor='w')
        self.label(brand, 'SECURITY WORKSPACE', 9, C['muted'], True).pack(anchor='w', pady=(3, 0))
        self.label(side, 'WORKSPACE', 9, C['muted'], True).pack(anchor='w', padx=18, pady=(0, 4))
        self.button(side, 'Buat kunci RSA', self.create_key, 'Nav').pack(fill='x', padx=12, pady=1)
        self.label(side, 'ENKRIPSI MEDIA', 9, C['muted'], True).pack(anchor='w', padx=18, pady=(7, 3))
        for text, fn in [('Teks langsung', self.text_encryption),
                         ('File teks', lambda: self.encryption('Teks')),
                         ('Gambar', lambda: self.encryption('Gambar')),
                         ('Audio', lambda: self.encryption('Audio')),
                         ('Dokumen', lambda: self.encryption('Dokumen')),
                         ('Video', lambda: self.encryption('Video'))]:
            self.button(side, text, fn, 'Nav').pack(fill='x', padx=12, pady=1)
        self.label(side, 'PEMULIHAN', 9, C['muted'], True).pack(anchor='w', padx=18, pady=(7, 3))
        for text, fn in [('Dekripsi file', self.decryption), ('Verifikasi SHA-256', self.verification)]:
            self.button(side, text, fn, 'Nav').pack(fill='x', padx=12, pady=1)
        bottom = self.frame(side, C['sidebar'])
        bottom.pack(side='bottom', fill='x', padx=18, pady=10)
        self.label(bottom, 'MODE LOKAL', 10, C['teal'], True).pack(anchor='w')
        self.label(bottom, 'Tidak mengunggah\ndokumen ke internet.', 10, C['muted']).pack(anchor='w', pady=(5, 14))
        self.label(bottom, 'V6.0  /  Kriptografi', 10, C['muted']).pack(anchor='w')

        # Scroll the content on smaller displays; preserve a usable activity log.
        viewport = self.frame(shell, C['bg'])
        viewport.grid(row=0, column=1, sticky='nsew', padx=(18, 8), pady=12)
        canvas = tk.Canvas(viewport, bg=C['bg'], highlightthickness=0, borderwidth=0)
        scrollbar = ttk.Scrollbar(viewport, orient='vertical', command=canvas.yview)
        scrollbar.pack(side='right', fill='y')
        canvas.pack(side='left', fill='both', expand=True)
        canvas.configure(yscrollcommand=scrollbar.set)
        main = self.frame(canvas, C['bg'])
        window = canvas.create_window(0, 0, anchor='nw', window=main)
        def resize_content(event=None):
            canvas.itemconfigure(window, width=max(1, canvas.winfo_width()),
                                 height=max(canvas.winfo_height(), main.winfo_reqheight()))
            canvas.configure(scrollregion=canvas.bbox('all'))
        main.bind('<Configure>', resize_content)
        canvas.bind('<Configure>', resize_content)
        self.dashboard_canvas = canvas
        top = self.frame(main, C['bg'])
        top.pack(fill='x', pady=(0, 6))
        self.label(top, 'Multimedia security', 24, bold=True).pack(anchor='w')
        self.label(top, 'Teks, gambar, audio, dokumen & video • enkripsi lokal.', 11, C['muted']).pack(anchor='w', pady=(4, 0))
        metrics = self.frame(main, C['bg'])
        metrics.pack(fill='x', pady=(0, 6))
        for i, (title, value, desc) in enumerate([
                ('ASIMETRIS', 'RSA-3072', 'OAEP / SHA-256'),
                ('SIMETRIS', 'AES-256', 'GCM authenticated'),
                ('BATAS FILE', format_size(MAX_FILE_SIZE), 'Ukuran file asli')]):
            metrics.columnconfigure(i, weight=1, uniform='metric')
            cell = self.frame(metrics, border=True)
            cell.grid(row=0, column=i, sticky='nsew', padx=(0 if i == 0 else 5, 0 if i == 2 else 5))
            self.label(cell, title, 9, C['muted'], True).pack(anchor='w', padx=12, pady=(5, 2))
            self.label(cell, value, 19, bold=True).pack(anchor='w', padx=12)
            self.label(cell, desc, 10, C['muted']).pack(anchor='w', padx=12, pady=(2, 7))

        tools = self.frame(main, C['bg'])
        tools.pack(fill='x', pady=(0, 6))
        self.label(tools, 'ANALISIS & EDUKASI', 9, C['muted'], True).grid(row=0, column=0, columnspan=4, sticky='w', pady=(0, 4))
        for index, (name, action) in enumerate([
                ('Visualisasi RSA / AES', self.open_visualization),
                ('Performa', self.open_performance),
                ('Uji keamanan', self.open_security),
                ('Laporan PDF', self.open_report)]):
            tools.columnconfigure(index, weight=1, uniform='tools')
            self.button(tools, name, action).grid(row=1, column=index, sticky='ew', padx=(0,4))

        keyline = self.frame(main, border=True)
        keyline.pack(fill='x', pady=(0, 6))
        keytext = self.frame(keyline)
        keytext.pack(side='left', fill='x', expand=True, padx=12, pady=9)
        self.label(keytext, 'Ketersediaan kunci', 11, bold=True).pack(anchor='w')
        self.key_label = self.label(keytext, size=10, color=C['amber'], textvariable=self.key_status)
        self.key_label.pack(anchor='w', pady=(3, 0))
        self.button(keyline, 'Buat kunci', self.create_key).pack(side='right', padx=10, pady=8)

        self.label(main, 'Pilih jenis media', 15, bold=True).pack(anchor='w', pady=(0, 6))
        actions = self.frame(main, C['bg'])
        actions.pack(fill='x', pady=(0, 6))
        media = [
            ('01  TEKS LANGSUNG', 'Ketik pesan', 'Input UTF-8', self.text_encryption, C['blue']),
            ('02  FILE TEKS', 'Pilih file teks', 'TXT / CSV / JSON', lambda: self.encryption('Teks'), '#60A5FA'),
            ('03  GAMBAR', 'Pilih gambar', 'JPG / PNG / GIF / WEBP', lambda: self.encryption('Gambar'), C['teal']),
            ('04  AUDIO', 'Pilih audio', 'MP3 / WAV / M4A / lainnya', lambda: self.encryption('Audio'), '#C084FC'),
            ('05  DOKUMEN', 'Pilih dokumen', 'PDF / DOCX', lambda: self.encryption('Dokumen'), C['amber']),
            ('06  VIDEO', 'Pilih video', 'MP4 / MOV', lambda: self.encryption('Video'), '#FB7185'),
        ]
        for i, (title, text, desc, fn, accent) in enumerate(media):
            col = i % 3
            actions.columnconfigure(col, weight=1, uniform='media')
            card = self.frame(actions, border=True)
            card.grid(row=i//3, column=col, sticky='nsew', padx=(0 if col==0 else 4, 0 if col==2 else 4), pady=(0, 6))
            self.label(card, title, 9, accent, True).pack(anchor='w', padx=9, pady=(5, 2))
            self.label(card, desc, 9, C['muted']).pack(anchor='w', padx=9, pady=(0, 5))
            self.button(card, text, fn, 'Media').pack(fill='x', padx=8, pady=(0, 5))
        recovery = self.frame(main, border=True)
        recovery.pack(fill='x', pady=(0, 6))
        recovery_text = self.frame(recovery)
        recovery_text.pack(side='left', fill='x', expand=True, padx=10, pady=5)
        self.label(recovery_text, 'Pulihkan file', 12, bold=True).pack(anchor='w')
        self.label(recovery_text, 'Otomatis kembali ke format asli', 9, C['muted']).pack(anchor='w')
        self.button(recovery, 'Dekripsi file', self.decryption, 'Primary').pack(side='right', padx=9, pady=6)
        self.label(main, size=10, color=C['muted'], textvariable=self.last_result).pack(side='bottom', fill='x', pady=(3, 0))
        footer = self.frame(main, C['bg'])
        footer.pack(side='bottom', fill='x', pady=(10, 0))
        self.status_label = self.label(footer, size=10, color=C['teal'], bold=True, textvariable=self.status)
        self.status_label.pack(side='left')
        self.label(footer, 'RSA Multimedia  /  V6.0', 10, C['muted']).pack(side='right')

        logs = self.frame(main, border=True)
        logs.pack(fill='both', expand=True)
        toolbar = self.frame(logs)
        toolbar.pack(fill='x', padx=12, pady=(8, 6))
        self.label(toolbar, 'Log aktivitas', 14, bold=True).pack(side='left')
        self.button(toolbar, 'Bersihkan', self.clear_log).pack(side='right')
        self.button(toolbar, 'Verifikasi SHA-256', self.verification).pack(side='right', padx=(0, 6))
        logbody = self.frame(logs, C['log'])
        logbody.pack(fill='both', expand=True, padx=12, pady=(0, 10))
        self.log_text = tk.Text(logbody, height=3, bg=C['log'], fg=C['text'],
                                font=('Menlo' if self.root.tk.call('tk', 'windowingsystem') == 'aqua' else 'Courier', 10),
                                wrap='word', relief='flat', borderwidth=0, padx=9, pady=8,
                                highlightthickness=0, state='disabled')
        scroll = ttk.Scrollbar(logbody, orient='vertical', command=self.log_text.yview)
        scroll.pack(side='right', fill='y')
        self.log_text.pack(side='left', fill='both', expand=True)
        self.log_text.configure(yscrollcommand=scroll.set)
        for tag, color in [('INFO', C['muted']), ('OK', C['teal']), ('WARN', C['amber']), ('ERROR', C['red'])]:
            self.log_text.tag_configure(tag, foreground=color)

    def log(self, level, text):
        self.log_text.configure(state='normal')
        self.log_text.insert('end', f'{time.strftime("%H:%M:%S")}  {level:<5}  {text}\n', level)
        self.log_text.see('end')
        self.log_text.configure(state='disabled')

    def clear_log(self):
        self.log_text.configure(state='normal')
        self.log_text.delete('1.0', 'end')
        self.log_text.configure(state='disabled')
        self.log('INFO', 'Activity log dibersihkan.')

    def set_status(self, text, color='teal'):
        self.status.set(text)
        self.status_label.configure(fg=C[color])
        self.root.update_idletasks()

    def refresh_keys(self):
        pub = (self.key_folder / 'public_key.pem').is_file()
        priv = (self.key_folder / 'private_key.pem').is_file()
        if pub and priv:
            text, color = '2 file kunci ditemukan; kecocokan belum diuji.', 'teal'
        elif pub or priv:
            text, color = 'Hanya satu file kunci ditemukan.', 'amber'
        else:
            text, color = 'Belum ada kunci pada folder yang dipilih.', 'amber'
        self.key_status.set(text)
        self.key_label.configure(fg=C[color])

    def fail(self, title, error):
        self.set_status(title, 'red')
        self.log('ERROR', f'{title}: {error}')
        messagebox.showerror(title, str(error), parent=self.root)

    def choose(self, title, folder, kind, pattern):
        return filedialog.askopenfilename(title=title, initialdir=str(folder),
                                           filetypes=[(kind, pattern)], parent=self.root)

    def choose_media(self, title, folder):
        return filedialog.askopenfilename(title=title, initialdir=str(folder),
                                           filetypes=FILE_TYPES, parent=self.root)

    def destination(self, title, folder, stem, extension):
        value = filedialog.asksaveasfilename(title=title, initialdir=str(folder),
                    initialfile=stem, defaultextension=extension,
                    filetypes=[(extension[1:].upper() + ' File', '*' + extension)], parent=self.root)
        if not value:
            return None
        path = normalize_extension(value, extension)
        if path.exists():
            raise FileExistsError('File tujuan sudah ada. Pilih nama lain; file lama tidak ditimpa.')
        return path

    def create_key(self):
        folder = filedialog.askdirectory(title='Pilih folder kunci (gunakan folder baru untuk kunci baru)',
                                          initialdir=str(KEYS), parent=self.root)
        if not folder:
            return
        folder = Path(folder)
        if (folder / 'public_key.pem').exists() or (folder / 'private_key.pem').exists():
            self.key_folder = folder
            self.refresh_keys()
            messagebox.showinfo('Kunci sudah ada', 'Kunci lama tidak ditimpa. Gunakan folder baru untuk membuat pasangan lain.', parent=self.root)
            return
        password = simpledialog.askstring('Private key', 'Buat password minimal 8 karakter (disarankan panjang dan unik):', show='*', parent=self.root)
        if password is None:
            return
        if len(password) < 8:
            self.fail('Password tidak valid', 'Minimal 8 karakter.')
            return
        confirm = simpledialog.askstring('Konfirmasi password', 'Masukkan ulang password:', show='*', parent=self.root)
        if confirm is None:
            return
        if password != confirm:
            self.fail('Password tidak cocok', 'Ulangi proses pembuatan kunci.')
            return
        try:
            self.set_status('Membuat pasangan kunci...')
            start = time.perf_counter()
            public, private = generate_keys(folder, password)
            duration = time.perf_counter() - start
            self.key_folder = folder
            self.refresh_keys()
            self.log('OK', f'RSA key berhasil dibuat ({duration:.4f} detik).')
            self.log('INFO', f'Public: {Path(public).name} | Private: {Path(private).name}')
            self.set_status('Pasangan kunci dibuat')
            self.last_result.set(f'Operasi terakhir: generate key / {duration:.4f} detik')
            messagebox.showinfo('Kunci berhasil dibuat', f'Public key:\n{public}\n\nPrivate key:\n{private}\n\nSimpan private key dan password dengan aman.', parent=self.root)
        except Exception as exc:
            self.fail('Generate key gagal', exc)

    def encryption(self, category):
        extensions = GROUPS[category]
        patterns = tuple('*' + ext for ext in extensions) + tuple('*' + ext.upper() for ext in extensions)
        source = self.choose(f'Pilih file {category.lower()}', DOCS, category, patterns)
        if not source:
            return
        source = Path(source)
        try:
            if source.suffix.lower() not in extensions:
                raise ValueError(f'File tidak sesuai kategori {category}. Pilih: {", ".join(extensions)}.')
            size = source.stat().st_size
            if size > MAX_FILE_SIZE:
                raise ValueError(f'Ukuran {format_size(size)} melebihi batas {format_size(MAX_FILE_SIZE)}.')
            key = self.choose('Pilih public key', self.key_folder, 'PEM File', '*.pem')
            if not key:
                return
            dest = self.destination('Simpan file terenkripsi', ENC, source.name, '.rsa')
            if dest is None:
                return
            self.set_status('Enkripsi berlangsung...')
            self.log('INFO', f'Enkripsi [{category}]: {source.name}')
            start = time.perf_counter()
            encrypt_file(source, key, dest)
            elapsed = time.perf_counter() - start
            result_size = dest.stat().st_size
            self.log('OK', f'Output: {dest.name} | {format_size(size)} -> {format_size(result_size)} | {elapsed:.4f} detik')
            self.set_status('Enkripsi berhasil')
            self.last_result.set(f'Operasi terakhir: enkripsi / {elapsed:.4f} detik')
            messagebox.showinfo('Enkripsi berhasil', f'Output: {dest}\n\nAsli: {format_size(size)}\nTerenkripsi: {format_size(result_size)}\nDurasi: {elapsed:.4f} detik', parent=self.root)
        except Exception as exc:
            self.fail('Enkripsi gagal', exc)

    def text_encryption(self):
        popup = tk.Toplevel(self.root)
        popup.title('Enkripsi teks langsung')
        popup.geometry('580x360')
        popup.configure(bg=C['bg'])
        popup.transient(self.root)
        self.label(popup, 'Tulis pesan (UTF-8)', 16, bold=True).pack(anchor='w', padx=16, pady=12)
        editor = tk.Text(popup, wrap='word', bg=C['log'], fg=C['text'], insertbackground=C['text'], padx=10, pady=10)
        editor.pack(fill='both', expand=True, padx=16)
        editor.focus_set()
        def submit():
            text = editor.get('1.0', 'end-1c')
            if not text:
                messagebox.showwarning('Teks kosong', 'Masukkan pesan terlebih dahulu.', parent=popup)
                return
            if len(text.encode('utf-8')) > MAX_FILE_SIZE:
                messagebox.showwarning('Terlalu besar', 'Pesan melebihi 10 MiB.', parent=popup)
                return
            popup.destroy()
            self.encrypt_message(text)
        self.button(popup, 'Enkripsi pesan', submit, 'Primary').pack(fill='x', padx=16, pady=12)

    def encrypt_message(self, text):
        try:
            key = self.choose('Pilih public key', self.key_folder, 'PEM File', '*.pem')
            if not key:
                return
            dest = self.destination('Simpan pesan terenkripsi', ENC, 'pesan.txt', '.rsa')
            if dest is None:
                return
            self.set_status('Enkripsi teks berlangsung...')
            start = time.perf_counter()
            encrypt_text(text, key, dest)
            elapsed = time.perf_counter() - start
            self.log('OK', f'Teks -> {dest.name} | {format_size(dest.stat().st_size)} | {elapsed:.4f} detik')
            self.set_status('Enkripsi teks berhasil')
            self.last_result.set(f'Operasi terakhir: enkripsi teks / {elapsed:.4f} detik')
            messagebox.showinfo('Enkripsi berhasil', f'Output: {dest}', parent=self.root)
        except Exception as exc:
            self.fail('Enkripsi teks gagal', exc)

    def decryption(self):
        source = self.choose('Pilih file .rsa', ENC, 'RSA File', '*.rsa')
        if not source:
            return
        source = Path(source)
        key = self.choose('Pilih private key', self.key_folder, 'PEM File', '*.pem')
        if not key:
            return
        password = simpledialog.askstring('Private key', 'Masukkan password private key:', show='*', parent=self.root)
        if password is None:
            return
        if not password:
            self.fail('Password kosong', 'Masukkan password private key.')
            return
        try:
            self.set_status('Dekripsi berlangsung...')
            self.log('INFO', f'Dekripsi: {source.name}')
            start = time.perf_counter()
            name, data = decrypt_data(source, key, password)
            elapsed = time.perf_counter() - start
            original = Path(name)
            dest = self.destination('Simpan file hasil dekripsi', DEC, original.stem + '_hasil', original.suffix)
            if dest is None:
                self.set_status('Penyimpanan dibatalkan', 'amber')
                return
            save_restored(dest, name, data)
            digest = sha256_file(dest)
            self.log('OK', f'Output: {dest.name} | {format_size(dest.stat().st_size)} | {elapsed:.4f} detik')
            self.log('INFO', f'SHA-256 hasil: {digest}')
            self.set_status('Dekripsi berhasil')
            self.last_result.set(f'Operasi terakhir: dekripsi / {elapsed:.4f} detik (tanpa dialog & simpan)')
            messagebox.showinfo('Dekripsi berhasil', f'Format asli: {original.suffix}\nOutput: {dest}\n\nDurasi dekripsi: {elapsed:.4f} detik\nGunakan Verifikasi SHA-256 untuk membandingkan file.', parent=self.root)
        except InvalidTag:
            self.fail('Dekripsi gagal', 'Autentikasi AES-GCM gagal. File mungkin rusak atau telah diubah.')
        except Exception as exc:
            self.fail('Dekripsi gagal', f'{exc}\nPeriksa file, private key, dan password.')

    def verification(self):
        original = self.choose_media('Pilih file asli', DOCS)
        if not original:
            return
        restored = self.choose_media('Pilih file hasil dekripsi', DEC)
        if not restored:
            return
        try:
            if Path(original).resolve() == Path(restored).resolve():
                raise ValueError('Pilih dua file berbeda: file asli dan file hasil dekripsi.')
            self.set_status('Memeriksa integritas...')
            start = time.perf_counter()
            a, b, identical = verify_files(original, restored)
            elapsed = time.perf_counter() - start
            self.log('INFO', f'Asli ({Path(original).name}): {a}')
            self.log('INFO', f'Hasil ({Path(restored).name}): {b}')
            text = 'IDENTIK - SHA-256 dan seluruh byte sama.' if identical else 'BERBEDA - isi dokumen tidak sama.'
            self.log('OK' if identical else 'WARN', text)
            self.set_status('Verifikasi: IDENTIK' if identical else 'Verifikasi: BERBEDA', 'teal' if identical else 'amber')
            self.last_result.set(f'Operasi terakhir: verifikasi / {elapsed:.4f} detik')
            dialog = messagebox.showinfo if identical else messagebox.showwarning
            dialog('Hasil verifikasi', f'{text}\n\nSHA-256 asli:\n{a}\n\nSHA-256 hasil:\n{b}', parent=self.root)
        except Exception as exc:
            self.fail('Verifikasi gagal', exc)


