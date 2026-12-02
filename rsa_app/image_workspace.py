"""V6.0 module: image workspace."""
import hashlib
import io
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog
from PIL import Image, ImageTk
from cryptography.exceptions import InvalidTag
from .text_workspace import MAX_CONTAINER
from .dashboard import C, DOCS, ENC, DEC, format_size, normalize_extension
from .crypto import (GROUPS, MAX_FILE_SIZE, HEADER_SIZE, read_limited,
                           encrypt_data, decrypt_data, save_restored, validate_name)

IMAGE_EXTS = GROUPS['Gambar']
IMAGE_TYPES = [('Gambar', tuple('*' + e for e in IMAGE_EXTS))]
PREVIEW_PIXELS = 20_000_000


def image_preview(data):
    """Decode first frame for display only; preserve original bytes separately."""
    with Image.open(io.BytesIO(data)) as im:
        w, h = im.size
        if w * h > PREVIEW_PIXELS:
            raise ValueError('Resolusi gambar melebihi batas preview 20 megapiksel.')
        meta = f'{im.format} | {w} x {h} px | {format_size(len(data))}'
        im.thumbnail((640, 480), Image.Resampling.LANCZOS)
        return im.convert('RGB'), meta


def ciphertext_preview(blob):
    """Map actual AES ciphertext bytes (excluding header and GCM tag) to RGB."""
    raw = blob[HEADER_SIZE:-16]
    if not raw:
        raise ValueError('Ciphertext kosong.')
    # Sample an evenly spaced subset for large files, never generate random pixels.
    stride = max(1, (len(raw) + 192*144*3 - 1) // (192*144*3))
    sampled = raw[::stride][:192*144*3]
    pixels = (len(sampled) + 2) // 3
    width = min(192, max(1, pixels))
    height = (pixels + width - 1) // width
    padded = sampled.ljust(width * height * 3, b'\x00')
    im = Image.frombytes('RGB', (width, height), padded)
    return im, f'{len(sampled):,} byte sampel | RGB | padding hitam bila perlu'


class ImageWorkspace:
    def __init__(self, app):
        self.app = app
        self.window = tk.Toplevel(app.root)
        self.window.title('RSA Multimedia | Image Workspace V6.0')
        self.window.transient(app.root)
        self.window.configure(bg=C['bg'])
        self.window.geometry(f'{min(1120, self.window.winfo_screenwidth()-80)}x{min(730, self.window.winfo_screenheight()-110)}')
        self.window.minsize(780, 560)
        self.original = None  # (filename, bytes), snapshot at selection
        self.source = None
        self.reference = None
        self.restored = None
        self.images = {}
        self.photos = {}
        self.canvases = {}
        self.info = {}
        self.enc_time = tk.StringVar(value='—')
        self.dec_time = tk.StringVar(value='—')
        self.integrity = tk.StringVar(value='Belum diperiksa')
        self.status = tk.StringVar(value='Pilih gambar atau buka file .rsa berisi gambar.')
        self.hashes = tk.StringVar(value='SHA-256 asli: —\nSHA-256 hasil: —')
        self.build()

    def build(self):
        a = self.app
        body = a.frame(self.window, C['bg']); body.pack(fill='both', expand=True, padx=18, pady=12)
        head = a.frame(body, C['bg']); head.pack(fill='x', pady=(0,8))
        a.button(head, 'Tutup workspace', self.window.destroy).pack(side='right')
        a.label(head, 'Image cryptography', 24, bold=True).pack(anchor='w')
        a.label(head, 'RSA-3072 / OAEP-SHA-256 + AES-256-GCM • Maks. 10 MiB', 10, C['muted']).pack(anchor='w')
        metrics = a.frame(body, C['bg']); metrics.pack(fill='x', pady=(0,8))
        for i,(title,var) in enumerate([('ENKRIPSI (ms)',self.enc_time),('DEKRIPSI (ms)',self.dec_time),('INTEGRITAS',self.integrity)]):
            metrics.columnconfigure(i,weight=1,uniform='metric')
            card=a.frame(metrics,border=True); card.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(card,title,9,C['muted'],True).pack(anchor='w',padx=10,pady=(6,2))
            a.label(card,size=14,color=C['teal'],bold=True,textvariable=var).pack(anchor='w',padx=10,pady=(0,6))
        panels=a.frame(body,C['bg']); panels.pack(fill='both',expand=True)
        panels.rowconfigure(0,weight=1)
        for i,(key,title,color) in enumerate([('original','01 / GAMBAR ASLI','#60A5FA'),('cipher','02 / CIPHERTEXT',C['amber']),('restored','03 / HASIL DEKRIPSI',C['teal'])]):
            panels.columnconfigure(i,weight=1,uniform='preview')
            card=a.frame(panels,border=True); card.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(card,title,11,color,True).pack(anchor='w',padx=9,pady=7)
            self.info[key]=tk.StringVar(value='Belum ada data')
            a.label(card,size=9,color=C['muted'],textvariable=self.info[key],wraplength=230).pack(side='bottom',fill='x',padx=9,pady=7)
            buttons=a.frame(card); buttons.pack(side='bottom',fill='x',padx=8,pady=5)
            if key=='original':
                a.button(buttons,'Pilih gambar',self.choose_image).pack(fill='x',pady=2)
                self.encrypt_button=a.button(buttons,'Enkripsi gambar',self.encrypt,'Primary'); self.encrypt_button.pack(fill='x',pady=2)
                self.encrypt_button.configure(state='disabled')
            elif key=='cipher':
                a.button(buttons,'Buka .rsa',self.open_cipher).pack(fill='x',pady=2)
                self.decrypt_button=a.button(buttons,'Dekripsi gambar',self.decrypt,'Primary'); self.decrypt_button.pack(fill='x',pady=2)
                self.decrypt_button.configure(state='disabled')
            else:
                self.save_button=a.button(buttons,'Simpan gambar',self.save,'Primary'); self.save_button.pack(fill='x',pady=2)
                self.save_button.configure(state='disabled')
                a.button(buttons,'Reset workspace',self.reset).pack(fill='x',pady=2)
            canvas=tk.Canvas(card,bg=C['log'],highlightthickness=0,width=180,height=150)
            canvas.pack(fill='both',expand=True,padx=8,pady=4)
            self.canvases[key]=canvas
            canvas.bind('<Configure>',lambda event,k=key:self.render(k))
        footer=a.frame(body,border=True); footer.pack(fill='x',pady=(8,0))
        a.label(footer,size=10,color=C['muted'],textvariable=self.hashes,wraplength=700).pack(anchor='w',padx=10,pady=6)
        a.label(body,size=10,color=C['muted'],textvariable=self.status,wraplength=720).pack(fill='x',pady=(6,0))
        a.label(body,'Preview tidak mengubah file asli. GIF: frame pertama. Waktu backend; dekripsi tanpa dialog dan penyimpanan.',9,C['muted'],wraplength=720).pack(fill='x')

    def render(self,key):
        canvas=self.canvases[key]; canvas.delete('all')
        w,h=canvas.winfo_width(),canvas.winfo_height()
        im=self.images.get(key)
        if im is None:
            canvas.create_text(w/2,h/2,text='Belum ada preview',fill=C['muted'],font=('Helvetica',10)); return
        if w<5 or h<5: return
        if key=='cipher':
            ratio=min((w-8)/im.width,(h-8)/im.height)
            thumb=im.resize((max(1,int(im.width*ratio)),max(1,int(im.height*ratio))),Image.Resampling.NEAREST)
        else:
            thumb=im.copy(); thumb.thumbnail((w-8,h-8),Image.Resampling.LANCZOS)
        self.photos[key]=ImageTk.PhotoImage(thumb,master=self.window)
        canvas.create_image(w/2,h/2,image=self.photos[key])

    def show(self,key,im=None,info='Belum ada data'):
        self.images[key]=im; self.info[key].set(info); self.render(key)

    def clear_result(self):
        self.restored=None; self.show('restored'); self.dec_time.set('—'); self.integrity.set('Belum diperiksa')
        self.save_button.configure(state='disabled')
        digest=hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—'
        self.hashes.set(f'SHA-256 asli: {digest}\nSHA-256 hasil: —')

    def reset(self):
        self.original=self.source=self.reference=None
        self.show('original'); self.show('cipher'); self.clear_result(); self.enc_time.set('—')
        self.encrypt_button.configure(state='disabled'); self.decrypt_button.configure(state='disabled')
        self.status.set('Workspace dikosongkan. File di disk tidak dihapus.')

    def preview_or_note(self,data):
        try: return image_preview(data)
        except Exception as exc: return None, f'{format_size(len(data))} | Preview tidak tersedia: {exc}'

    def choose_image(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(DOCS),title='Pilih gambar asli',filetypes=IMAGE_TYPES)
        if not path:return
        try:
            p=Path(path); validate_name(p.name)
            if p.suffix.lower() not in IMAGE_EXTS: raise ValueError('Pilih format gambar yang didukung.')
            data=read_limited(p,MAX_FILE_SIZE)
            if not data: raise ValueError('File kosong.')
            im,meta=self.preview_or_note(data)
            self.reset(); self.original=(p.name,data)
            self.show('original',im,f'{p.name}\n{meta}')
            self.encrypt_button.configure(state='normal')
            self.status.set('Gambar dipilih. Klik Enkripsi gambar. Preview hanya untuk tampilan.')
        except Exception as exc:self.error('Gagal membuka gambar',exc)

    def key(self,private=False):
        return filedialog.askopenfilename(parent=self.window,initialdir=str(self.app.key_folder),title='Pilih private key' if private else 'Pilih public key',filetypes=[('PEM','*.pem')])

    def destination(self,folder,stem,suffix):
        path=filedialog.asksaveasfilename(parent=self.window,initialdir=str(folder),initialfile=stem,defaultextension=suffix,filetypes=[(suffix[1:].upper(),'*'+suffix)])
        if not path:return None
        p=normalize_extension(path,suffix)
        if p.exists():raise FileExistsError('File tujuan sudah ada. Gunakan nama baru.')
        return p

    def show_cipher(self,path,reference=None):
        blob=read_limited(path,MAX_CONTAINER)
        if len(blob)<HEADER_SIZE+16 or blob[:8]!=b'RSAFILE1':raise ValueError('Pilih file multimedia .rsa V4 atau lebih baru.')
        im,meta=ciphertext_preview(blob)
        self.source=Path(path); self.reference=reference; self.clear_result()
        self.show('cipher',im,f'{self.source.name} | {format_size(len(blob))}\n{meta}')
        self.decrypt_button.configure(state='normal')

    def encrypt(self):
        if self.original is None:return
        try:
            name,data=self.original; key=self.key()
            if not key:return
            out=self.destination(ENC,name,'.rsa')
            if out is None:return
            start=time.perf_counter(); encrypt_data(data,name,key,out); elapsed=(time.perf_counter()-start)*1000
            self.show_cipher(out,data); self.enc_time.set(f'{elapsed:.3f}')
            self.status.set(f'Enkripsi berhasil: {out.name}. Visualisasi berasal dari byte ciphertext AES.')
            self.app.log('OK',f'Image Workspace: enkripsi {out.name} | {elapsed:.3f} ms')
        except Exception as exc:self.error('Enkripsi gagal',exc)

    def open_cipher(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(ENC),title='Buka file .rsa berisi gambar',filetypes=[('RSA','*.rsa')])
        if not path:return
        try:
            self.show_cipher(path); self.original=None; self.show('original'); self.enc_time.set('—')
            self.encrypt_button.configure(state='disabled')
            self.status.set('File dibuka. Jenis media dan integritas baru diketahui setelah dekripsi.')
        except Exception as exc:self.error('Gagal membuka ciphertext',exc)

    def decrypt(self):
        if self.source is None:return
        key=self.key(True)
        if not key:return
        password=simpledialog.askstring('Private key','Masukkan password private key:',show='*',parent=self.window)
        if password is None:return
        self.clear_result()
        try:
            start=time.perf_counter(); name,data=decrypt_data(self.source,key,password); elapsed=(time.perf_counter()-start)*1000
            if Path(name).suffix.lower() not in IMAGE_EXTS:raise ValueError('Isi bukan kategori gambar. Gunakan menu Dekripsi file biasa.')
            im,meta=self.preview_or_note(data)
            self.restored=(name,data); self.show('restored',im,f'{name}\n{meta}'); self.dec_time.set(f'{elapsed:.3f}')
            digest=hashlib.sha256(data).hexdigest(); original=hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—'
            same=self.reference is not None and data==self.reference and digest==original
            result=('IDENTIK' if same else 'BERBEDA') if self.reference is not None else 'Tag GCM valid'
            self.integrity.set(result); self.hashes.set(f'SHA-256 asli: {original}\nSHA-256 hasil: {digest}')
            self.save_button.configure(state='normal'); self.status.set(f'Dekripsi berhasil. {result}. Simpan gambar untuk memulihkan file asli.')
            self.app.log('OK',f'Image Workspace: dekripsi {name} | {elapsed:.3f} ms | {result}')
        except InvalidTag:self.error('Dekripsi gagal','Autentikasi AES-GCM gagal; file mungkin rusak atau diubah.')
        except Exception as exc:self.error('Dekripsi gagal',exc)

    def save(self):
        if self.restored is None:return
        try:
            name,data=self.restored; original=Path(name)
            out=self.destination(DEC,original.stem+'_workspace_hasil',original.suffix)
            if out is None:return
            save_restored(out,name,data); self.status.set(f'Hasil tersimpan: {out.name}')
            self.app.log('OK',f'Image Workspace: hasil tersimpan {out.name}')
        except Exception as exc:self.error('Gagal menyimpan',exc)

    def error(self,title,exc):
        self.status.set(f'{title}: {exc}'); self.app.log('ERROR',f'Image Workspace: {title}')
        messagebox.showerror(title,str(exc),parent=self.window)


