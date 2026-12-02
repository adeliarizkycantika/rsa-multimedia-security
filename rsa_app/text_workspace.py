"""V6.0 module: text workspace."""
import base64
import hashlib
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox, simpledialog

from cryptography.exceptions import InvalidTag
from .dashboard import C, FONT, ENC, DEC, format_size, normalize_extension
from .crypto import (
    encrypt_text, decrypt_data, save_restored, read_limited,
    MAX_FILE_SIZE, HEADER_SIZE, MAX_NAME,
)

PREVIEW_BYTES = 3072
MAX_CONTAINER = HEADER_SIZE + 16 + 2 + MAX_NAME + MAX_FILE_SIZE


class TextWorkspace:
    def __init__(self, app):
        self.app = app
        self.window = tk.Toplevel(app.root)
        self.window.title('RSA Multimedia | Text Workspace')
        self.window.transient(app.root)
        self.window.configure(bg=C['bg'])
        self.window.geometry(f'{min(1080, max(720, app.root.winfo_screenwidth()-100))}x{min(710, max(560, app.root.winfo_screenheight()-110))}')
        self.window.minsize(720, 550)
        self.source = None
        self.reference = None
        self.restored = None
        self.preview = ''
        self.file_status = tk.StringVar(value='Belum ada file .rsa')
        self.status = tk.StringVar(value='Ketik pesan untuk memulai, atau buka file .rsa berisi teks UTF-8.')
        self.enc_time = tk.StringVar(value='—')
        self.dec_time = tk.StringVar(value='—')
        self.integrity = tk.StringVar(value='Belum diperiksa')
        self.build()
        self.editor.focus_set()

    def build(self):
        a = self.app
        w = self.window
        body = a.frame(w, C['bg'])
        body.pack(fill='both', expand=True, padx=18, pady=12)
        head = a.frame(body, C['bg'])
        head.pack(fill='x', pady=(0, 8))
        a.button(head, 'Tutup workspace', w.destroy).pack(side='right')
        a.label(head, 'Text cryptography', 24, bold=True).pack(anchor='w')
        a.label(head, 'RSA-3072 / OAEP-SHA-256 + AES-256-GCM • Maks. 10 MiB', 10, C['muted']).pack(anchor='w')
        metrics = a.frame(body, C['bg'])
        metrics.pack(fill='x', pady=(0, 8))
        for i, (title, variable) in enumerate((('ENKRIPSI (ms)', self.enc_time), ('DEKRIPSI (ms)', self.dec_time), ('INTEGRITAS', self.integrity))):
            metrics.columnconfigure(i, weight=1, uniform='metrics')
            card = a.frame(metrics, border=True)
            card.grid(row=0, column=i, sticky='nsew', padx=3)
            a.label(card, title, 9, C['muted'], True).pack(anchor='w', padx=10, pady=(6, 2))
            a.label(card, size=14, color=C['teal'], bold=True, textvariable=variable).pack(anchor='w', padx=10, pady=(0, 6))
        panels = a.frame(body, C['bg'])
        panels.pack(fill='both', expand=True)
        panels.columnconfigure(0, weight=1, uniform='text')
        panels.columnconfigure(1, weight=1, uniform='text')
        panels.rowconfigure(0, weight=1)
        panels.rowconfigure(1, weight=1)
        plain = a.frame(panels, border=True)
        plain.grid(row=0, column=0, sticky='nsew', padx=(0, 4), pady=(0, 5))
        cipher = a.frame(panels, border=True)
        cipher.grid(row=0, column=1, sticky='nsew', padx=(4, 0), pady=(0, 5))
        result = a.frame(panels, border=True)
        result.grid(row=1, column=0, columnspan=2, sticky='nsew', pady=(3, 0))
        a.label(plain, '01 / PLAINTEXT', 11, '#60A5FA', True).pack(anchor='w', padx=10, pady=6)
        plain_buttons = a.frame(plain)
        plain_buttons.pack(side='bottom', fill='x', padx=8, pady=6)
        a.button(plain_buttons, 'Enkripsi teks', self.encrypt, 'Primary').pack(side='left', fill='x', expand=True, padx=(0, 4))
        a.button(plain_buttons, 'Reset', self.reset).pack(side='right')
        self.editor = self.text_box(plain, editable=True)
        a.label(cipher, '02 / CIPHERTEXT — Base64 preview', 11, C['amber'], True).pack(anchor='w', padx=10, pady=6)
        a.label(cipher, size=9, color=C['muted'], textvariable=self.file_status, wraplength=360).pack(anchor='w', padx=10)
        cipher_buttons = a.frame(cipher)
        cipher_buttons.pack(side='bottom', fill='x', padx=8, pady=6)
        a.button(cipher_buttons, 'Buka .rsa', self.open_cipher).pack(side='left', padx=(0, 4))
        self.decrypt_button = a.button(cipher_buttons, 'Dekripsi', self.decrypt, 'Primary')
        self.decrypt_button.pack(side='left', fill='x', expand=True, padx=(0, 4))
        self.decrypt_button.configure(state='disabled')
        self.copy_button = a.button(cipher_buttons, 'Salin preview', self.copy_preview)
        self.copy_button.pack(side='right')
        self.copy_button.configure(state='disabled')
        self.cipher_view = self.text_box(cipher)
        a.label(result, '03 / HASIL DEKRIPSI', 11, C['teal'], True).pack(anchor='w', padx=10, pady=6)
        result_buttons = a.frame(result)
        result_buttons.pack(side='bottom', fill='x', padx=8, pady=6)
        self.save_button = a.button(result_buttons, 'Simpan hasil teks', self.save, 'Primary')
        self.save_button.pack(side='right')
        self.save_button.configure(state='disabled')
        self.hash_label = a.label(result_buttons, 'SHA-256: —', 9, C['muted'], wraplength=520)
        self.hash_label.pack(side='left', fill='x', expand=True)
        self.result_view = self.text_box(result)
        a.label(body, size=10, color=C['muted'], textvariable=self.status, wraplength=720).pack(fill='x', pady=(7, 0))
        a.label(body, 'Waktu mencakup operasi backend; dekripsi tidak termasuk dialog dan penyimpanan hasil.', 9, C['muted'], wraplength=720).pack(fill='x')

    def text_box(self, parent, editable=False):
        a = self.app
        frame = a.frame(parent, C['log'])
        frame.pack(fill='both', expand=True, padx=8, pady=4)
        text = tk.Text(frame, wrap='word', height=3, bg=C['log'], fg=C['text'], insertbackground=C['text'],
                       font=('Menlo' if self.window.tk.call('tk', 'windowingsystem') == 'aqua' else 'Courier', 10),
                       relief='flat', borderwidth=0, padx=8, pady=6, undo=editable)
        scroll = ttk.Scrollbar(frame, orient='vertical', command=text.yview)
        scroll.pack(side='right', fill='y')
        text.pack(fill='both', expand=True)
        text.configure(yscrollcommand=scroll.set, state='normal' if editable else 'disabled')
        return text

    @staticmethod
    def replace(widget, value):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        widget.insert('1.0', value)
        widget.configure(state='disabled')

    def clear_result(self):
        self.restored = None
        self.replace(self.result_view, '')
        self.save_button.configure(state='disabled')
        self.integrity.set('Belum diperiksa')
        self.dec_time.set('—')
        self.hash_label.configure(text='SHA-256: —')

    def reset(self):
        self.editor.delete('1.0', 'end')
        self.source = self.reference = None
        self.preview = ''
        self.replace(self.cipher_view, '')
        self.file_status.set('Belum ada file .rsa')
        self.enc_time.set('—')
        self.decrypt_button.configure(state='disabled')
        self.copy_button.configure(state='disabled')
        self.clear_result()
        self.status.set('Workspace dikosongkan. File pada disk tidak dihapus.')

    def choose_key(self, private=False):
        return filedialog.askopenfilename(parent=self.window, initialdir=str(self.app.key_folder),
                  title='Pilih private key' if private else 'Pilih public key', filetypes=[('PEM', '*.pem')])

    def destination(self, folder, stem, suffix):
        value = filedialog.asksaveasfilename(parent=self.window, initialdir=str(folder), initialfile=stem,
                  defaultextension=suffix, filetypes=[(suffix[1:].upper(), '*'+suffix)])
        if not value:
            return None
        dest = normalize_extension(value, suffix)
        if dest.exists():
            raise FileExistsError('File tujuan sudah ada. Pilih nama lain.')
        return dest

    def show_cipher(self, path, reference=None):
        path = Path(path)
        if path.suffix.lower() != '.rsa':
            raise ValueError('Pilih file .rsa.')
        blob = read_limited(path, MAX_CONTAINER)
        if len(blob) < HEADER_SIZE + 16 or blob[:8] not in (b'RSAFILE1', b'RSAPDF01'):
            raise ValueError('Format .rsa tidak dikenal atau tidak lengkap.')
        self.clear_result()
        self.source, self.reference = path, reference
        self.preview = base64.b64encode(blob[:PREVIEW_BYTES]).decode('ascii')
        truncated = len(blob) > PREVIEW_BYTES
        self.replace(self.cipher_view, self.preview + ('\n\n[Preview dipotong; file .rsa lengkap tetap tersimpan.]' if truncated else ''))
        self.file_status.set(f'{path.name} • {format_size(len(blob))} • ' + ('preview sebagian' if truncated else 'Base64 lengkap'))
        self.copy_button.configure(state='normal')
        self.decrypt_button.configure(state='normal')

    def copy_preview(self):
        if self.preview:
            self.window.clipboard_clear()
            self.window.clipboard_append(self.preview)
            self.status.set('Base64 preview disalin; gunakan file .rsa untuk dekripsi.')

    def open_cipher(self):
        path = filedialog.askopenfilename(parent=self.window, initialdir=str(ENC), title='Buka file .rsa berisi teks', filetypes=[('RSA File', '*.rsa')])
        if not path:
            return
        try:
            self.show_cipher(path)
            self.enc_time.set('—')
            self.status.set('File dibuka. Integritas belum diverifikasi.')
        except Exception as exc:
            self.error('Gagal membuka file', exc)

    def encrypt(self):
        try:
            text = self.editor.get('1.0', 'end-1c')
            data = text.encode('utf-8')
            if not 0 < len(data) <= MAX_FILE_SIZE:
                raise ValueError('Pesan kosong atau melebihi 10 MiB.')
            key = self.choose_key()
            if not key:
                return
            dest = self.destination(ENC, 'pesan_workspace.txt', '.rsa')
            if dest is None:
                return
            start = time.perf_counter()
            encrypt_text(text, key, dest)
            elapsed = (time.perf_counter()-start)*1000
            self.show_cipher(dest, data)
            self.enc_time.set(f'{elapsed:.3f}')
            self.status.set(f'Enkripsi berhasil: {dest.name}. Silakan dekripsi.')
            self.app.log('OK', f'Text Workspace: enkripsi {dest.name} | {elapsed:.3f} ms')
            self.app.set_status('Enkripsi teks berhasil')
            self.app.last_result.set(f'Operasi terakhir: enkripsi teks / {elapsed/1000:.4f} detik')
        except Exception as exc:
            self.error('Enkripsi gagal', exc)

    def decrypt(self):
        if self.source is None:
            return
        self.clear_result()
        try:
            key = self.choose_key(private=True)
            if not key:
                return
            password = simpledialog.askstring('Private key', 'Masukkan password private key:', show='*', parent=self.window)
            if password is None:
                return
            if not password:
                raise ValueError('Password tidak boleh kosong.')
            start = time.perf_counter()
            name, data = decrypt_data(self.source, key, password)
            elapsed = (time.perf_counter()-start)*1000
            if Path(name).suffix.lower() not in ('.txt', '.csv', '.json'):
                raise ValueError('File asli bukan teks. Gunakan menu Dekripsi file pada dashboard.')
            text = data.decode('utf-8')
            self.restored = (name, data)
            self.replace(self.result_view, text)
            self.dec_time.set(f'{elapsed:.3f}')
            digest = hashlib.sha256(data).hexdigest()
            self.hash_label.configure(text=f'SHA-256: {digest}')
            if self.reference is None:
                integrity = 'Tag GCM valid'
                note = 'Dekripsi berhasil; tag GCM valid. Tidak ada plaintext pembanding.'
            else:
                same = data == self.reference and digest == hashlib.sha256(self.reference).hexdigest()
                integrity = 'IDENTIK' if same else 'BERBEDA'
                note = f'Dekripsi berhasil. Dibandingkan dengan plaintext saat enkripsi: {integrity}.'
            self.integrity.set(integrity)
            self.status.set(note)
            self.save_button.configure(state='normal')
            self.app.log('OK', f'Text Workspace: dekripsi {self.source.name} | {elapsed:.3f} ms | {integrity}')
            self.app.set_status('Dekripsi teks berhasil')
            self.app.last_result.set(f'Operasi terakhir: dekripsi teks / {elapsed/1000:.4f} detik')
        except InvalidTag:
            self.error('Dekripsi gagal', 'Autentikasi AES-GCM gagal; file mungkin rusak atau diubah.')
        except UnicodeDecodeError:
            self.error('Dekripsi gagal', 'Teks bukan UTF-8. Gunakan menu Dekripsi file untuk memulihkan byte asli.')
        except Exception as exc:
            self.error('Dekripsi gagal', exc)

    def save(self):
        if self.restored is None:
            return
        try:
            name, data = self.restored
            original = Path(name)
            dest = self.destination(DEC, original.stem+'_workspace_hasil', original.suffix)
            if dest is None:
                return
            save_restored(dest, name, data)
            self.status.set(f'Hasil tersimpan: {dest.name}')
            self.app.log('OK', f'Text Workspace: hasil tersimpan {dest.name}')
        except Exception as exc:
            self.error('Gagal menyimpan', exc)

    def error(self, title, error):
        self.status.set(f'{title}: {error}')
        self.app.log('ERROR', f'Text Workspace: {title}')
        messagebox.showerror(title, str(error), parent=self.window)


