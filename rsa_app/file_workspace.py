"""V6.0 module: file workspace."""
import hashlib
import io
import subprocess
import sys
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog
from PIL import Image, ImageTk
from cryptography.exceptions import InvalidTag

from .dashboard import C, DOCS, ENC, DEC, format_size, normalize_extension
from .text_workspace import MAX_CONTAINER
from .crypto import (GROUPS, MAX_FILE_SIZE, HEADER_SIZE, MAGIC, LEGACY,
                           read_limited, encrypt_data, decrypt_data, save_restored, validate_name)


def cipher_sample(blob):
    if len(blob) <= HEADER_SIZE + 16 or blob[:8] not in (MAGIC, LEGACY):
        raise ValueError('Format .rsa tidak dikenal atau tidak lengkap.')
    return blob[HEADER_SIZE:-16][:1024]


def pdf_preview(data):
    try:
        import pymupdf
    except ImportError:
        return None, 'Preview PDF opsional: instal pymupdf.'
    try:
        with pymupdf.open(stream=data, filetype='pdf') as doc:
            if doc.needs_pass:
                return None, 'PDF dilindungi password internal.'
            n = doc.page_count
            if not n:
                return None, 'PDF tidak memiliki halaman.'
            page = doc[0]
            rect = page.rect
            if rect.width <= 0 or rect.height <= 0:
                return None, f'{n} halaman | ukuran halaman tidak valid'
            scale = min(300 / rect.width, 320 / rect.height, 2.0)
            pix = page.get_pixmap(matrix=pymupdf.Matrix(scale, scale), colorspace=pymupdf.csRGB, alpha=False)
            return Image.frombytes('RGB', (pix.width, pix.height), pix.samples), f'{n} halaman | preview halaman 1'
    except Exception:
        return None, 'Preview PDF tidak tersedia; data biner tetap dapat dienkripsi.'


class FileWorkspace:
    def __init__(self, app, category):
        self.app, self.category = app, category
        self.exts = GROUPS[category]
        self.window = tk.Toplevel(app.root)
        self.window.title(f'RSA Multimedia | {category} Workspace V6.0')
        self.window.transient(app.root)
        self.window.configure(bg=C['bg'])
        self.window.geometry(f'{min(1120,self.window.winfo_screenwidth()-70)}x{min(740,self.window.winfo_screenheight()-90)}')
        self.window.minsize(760,560)
        self.original = self.original_path = self.source = self.reference = self.restored = self.saved_path = None
        self.enc_time = tk.StringVar(value='—'); self.dec_time = tk.StringVar(value='—')
        self.integrity = tk.StringVar(value='Belum diperiksa')
        self.status = tk.StringVar(value=f'Pilih {category.lower()} atau buka file .rsa.')
        self.hashes = tk.StringVar(value='SHA-256 asli: —\nSHA-256 hasil: —')
        self.info = {}; self.previews = {}; self.images = {}; self.controls = {}
        self.build()

    def build(self):
        a = self.app
        body = a.frame(self.window,C['bg']); body.pack(fill='both',expand=True,padx=18,pady=12)
        head = a.frame(body,C['bg']); head.pack(fill='x',pady=(0,8))
        a.button(head,'Tutup workspace',self.window.destroy).pack(side='right')
        a.label(head, 'Document cryptography' if self.category=='Dokumen' else 'Video cryptography',24,bold=True).pack(anchor='w')
        a.label(head,'RSA-3072 / OAEP-SHA-256 + AES-256-GCM • Maks. 10 MiB',10,C['muted']).pack(anchor='w')
        metrics=a.frame(body,C['bg']); metrics.pack(fill='x',pady=(0,8))
        for i,(title,var) in enumerate([('ENKRIPSI (ms)',self.enc_time),('DEKRIPSI (ms)',self.dec_time),('INTEGRITAS',self.integrity)]):
            metrics.columnconfigure(i,weight=1,uniform='m')
            card=a.frame(metrics,border=True); card.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(card,title,9,C['muted'],True).pack(anchor='w',padx=10,pady=(7,2))
            a.label(card,size=15,color=C['teal'],bold=True,textvariable=var).pack(anchor='w',padx=10,pady=(0,7))
        grid=a.frame(body,C['bg']); grid.pack(fill='both',expand=True)
        grid.rowconfigure(0,weight=1)
        for i,(key,title,color) in enumerate([('original','01 / FILE ASLI','#60A5FA'),('cipher','02 / CIPHERTEXT',C['amber']),('restored','03 / HASIL DEKRIPSI',C['teal'])]):
            grid.columnconfigure(i,weight=1,uniform='panel')
            card=a.frame(grid,border=True); card.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(card,title,11,color,True).pack(anchor='w',padx=10,pady=10)
            self.info[key]=tk.StringVar(value='Belum ada data')
            a.label(card,size=10,color=C['muted'],textvariable=self.info[key],wraplength=225).pack(fill='x',padx=10,pady=(0,8))
            if key=='cipher':
                p=tk.Text(card,bg=C['log'],fg=C['amber'],font=('Menlo',9),wrap='char',height=12,width=20,relief='flat',padx=8,pady=8)
                p.configure(state='disabled')
            else:
                p=tk.Label(card,bg=C['log'],fg=C['muted'],text='Preview belum tersedia',wraplength=205,justify='center',font=('Helvetica',11))
            p.pack(fill='both',expand=True,padx=9,pady=4); self.previews[key]=p
            actions=a.frame(card); actions.pack(fill='x',padx=8,pady=8)
            specs={'original':[('Pilih file',self.choose,None),('Buka asli',lambda:self.open_media('original'),'open_original'),('Enkripsi',self.encrypt,'encrypt')],
                   'cipher':[('Buka .rsa',self.open_cipher,None),('Dekripsi',self.decrypt,'decrypt')],
                   'restored':[('Simpan hasil',self.save,'save'),('Buka hasil tersimpan',lambda:self.open_media('restored'),'open_restored'),('Reset',self.reset,None)]}[key]
            for text,command,ident in specs:
                b=a.button(actions,text,command,'Primary' if ident in ('encrypt','decrypt','save') else 'Secondary'); b.pack(fill='x',pady=2)
                if ident: self.controls[ident]=b; b.configure(state='disabled')
        footer=a.frame(body,border=True); footer.pack(fill='x',pady=(8,0))
        a.label(footer,size=9,color=C['muted'],textvariable=self.hashes,wraplength=900).pack(anchor='w',padx=10,pady=7)
        a.label(body,size=10,color=C['muted'],textvariable=self.status,wraplength=900).pack(fill='x',pady=(5,0))
        a.label(body,'Preview video/DOCX melalui aplikasi sistem. Hasil dibuka setelah disimpan. Waktu dekripsi tidak mencakup penyimpanan hasil.',9,C['muted'],wraplength=900).pack(fill='x')

    def enable(self,key,on):
        self.controls[key].configure(state='normal' if on else 'disabled')

    def show_file(self,key,item=None):
        p=self.previews[key]; self.images.pop(key,None)
        if item is None:
            self.info[key].set('Belum ada data'); p.configure(image='',text='Preview belum tersedia'); return
        name,data=item; ext=Path(name).suffix.lower(); pic=None
        meta=f'{ext.upper()[1:]} | {format_size(len(data))}'
        if ext=='.pdf': pic,detail=pdf_preview(data); meta+='\n'+detail
        else: meta+='\nPreview melalui aplikasi sistem.'
        self.info[key].set(name+'\n'+meta)
        if pic is not None:
            pic.thumbnail((245,290)); self.images[key]=ImageTk.PhotoImage(pic,master=self.window)
            p.configure(image=self.images[key],text='')
        else:
            p.configure(image='',text=ext.upper()[1:]+'\n\n'+('Buka file asli' if key=='original' else 'Simpan hasil, lalu buka file'))

    def show_hex(self,data=b''):
        p=self.previews['cipher']; p.configure(state='normal'); p.delete('1.0','end')
        if data:
            p.insert('end','\n'.join(f'{i:04X}  '+data[i:i+12].hex(' ').upper() for i in range(0,len(data),12)))
        p.configure(state='disabled')

    def clear_result(self):
        self.restored=self.saved_path=None; self.show_file('restored'); self.dec_time.set('—'); self.integrity.set('Belum diperiksa')
        self.enable('save',False); self.enable('open_restored',False)
        digest=hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—'
        self.hashes.set(f'SHA-256 asli: {digest}\nSHA-256 hasil: —')

    def reset(self):
        self.original=self.original_path=self.source=self.reference=None; self.clear_result(); self.show_file('original')
        self.show_hex(); self.info['cipher'].set('Belum ada data'); self.enc_time.set('—')
        for k in ('encrypt','decrypt','open_original'): self.enable(k,False)
        self.status.set('Workspace dikosongkan; file di disk tidak dihapus.')

    def choose(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(DOCS),title=f'Pilih {self.category.lower()}',filetypes=[(self.category,tuple('*'+e for e in self.exts))])
        if not path:return
        try:
            p=Path(path); validate_name(p.name)
            if p.suffix.lower() not in self.exts: raise ValueError('Jenis file tidak sesuai kategori.')
            data=read_limited(p,MAX_FILE_SIZE)
            if not data: raise ValueError('File kosong.')
            self.reset(); self.original=(p.name,data); self.original_path=p; self.show_file('original',self.original)
            self.enable('encrypt',True); self.enable('open_original',True); self.status.set('File dipilih. Klik Enkripsi.')
        except Exception as e:self.error('Gagal membuka file',e)

    def key(self,private=False):
        return filedialog.askopenfilename(parent=self.window,initialdir=str(self.app.key_folder),title='Pilih private key' if private else 'Pilih public key',filetypes=[('PEM','*.pem')])

    def destination(self,folder,stem,suffix):
        path=filedialog.asksaveasfilename(parent=self.window,initialdir=str(folder),initialfile=stem,defaultextension=suffix,filetypes=[(suffix[1:].upper(),'*'+suffix)])
        if not path:return None
        p=normalize_extension(path,suffix)
        if p.exists():raise FileExistsError('File tujuan sudah ada. Gunakan nama baru.')
        return p

    def set_cipher(self,path,reference=None):
        blob=read_limited(path,MAX_CONTAINER); sample=cipher_sample(blob)
        self.source=Path(path); self.reference=reference; self.clear_result(); self.show_hex(sample)
        self.info['cipher'].set(f'{self.source.name}\n{format_size(len(blob))}\n{len(sample)} byte awal ciphertext AES (hex); belum diautentikasi')
        self.enable('decrypt',True)

    def encrypt(self):
        if self.original is None:return
        try:
            name,data=self.original; key=self.key()
            if not key:return
            out=self.destination(ENC,name,'.rsa')
            if out is None:return
            start=time.perf_counter(); encrypt_data(data,name,key,out); ms=(time.perf_counter()-start)*1000
            self.set_cipher(out,data); self.enc_time.set(f'{ms:.3f}'); self.status.set(f'Enkripsi berhasil: {out.name}')
            self.app.log('OK',f'{self.category} Workspace: enkripsi {out.name} | {ms:.3f} ms')
        except Exception as e:self.error('Enkripsi gagal',e)

    def open_cipher(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(ENC),title='Buka file .rsa',filetypes=[('RSA','*.rsa')])
        if not path:return
        try:
            self.set_cipher(path); self.original=self.original_path=None; self.show_file('original'); self.enc_time.set('—')
            self.enable('encrypt',False); self.enable('open_original',False); self.status.set('Format asli diketahui setelah autentikasi dan dekripsi.')
        except Exception as e:self.error('Gagal membuka ciphertext',e)

    def decrypt(self):
        if self.source is None:return
        key=self.key(True)
        if not key:return
        password=simpledialog.askstring('Private key','Masukkan password private key:',show='*',parent=self.window)
        if password is None:return
        self.clear_result()
        try:
            start=time.perf_counter(); name,data=decrypt_data(self.source,key,password); ms=(time.perf_counter()-start)*1000
            if Path(name).suffix.lower() not in self.exts:raise ValueError('Isi tidak sesuai kategori. Gunakan workspace yang tepat atau menu Dekripsi file.')
            self.restored=(name,data); self.show_file('restored',self.restored); self.dec_time.set(f'{ms:.3f}')
            digest=hashlib.sha256(data).hexdigest(); original=hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—'
            status=('IDENTIK' if data==self.reference and digest==original else 'BERBEDA') if self.reference is not None else 'Tag GCM valid'
            self.integrity.set(status); self.hashes.set(f'SHA-256 asli: {original}\nSHA-256 hasil: {digest}')
            self.enable('save',True); self.status.set(f'Dekripsi berhasil. {status}.'); self.app.log('OK',f'{self.category} Workspace: dekripsi {name} | {ms:.3f} ms | {status}')
        except InvalidTag:self.error('Dekripsi gagal','Autentikasi AES-GCM gagal.')
        except Exception as e:self.error('Dekripsi gagal',e)

    def save(self):
        if self.restored is None:return
        try:
            name,data=self.restored; p=Path(name); out=self.destination(DEC,p.stem+'_workspace_hasil',p.suffix)
            if out is None:return
            save_restored(out,name,data); self.saved_path=out; self.enable('open_restored',True)
            self.status.set(f'Hasil tersimpan: {out.name}'); self.app.log('OK',f'{self.category} Workspace: hasil tersimpan {out.name}')
        except Exception as e:self.error('Gagal menyimpan',e)

    def open_media(self,kind):
        path=self.original_path if kind=='original' else self.saved_path
        if path is None:return
        try:
            if sys.platform=='darwin':command=['open',str(path.resolve())]
            elif sys.platform.startswith('linux'):command=['xdg-open',str(path.resolve())]
            elif sys.platform=='win32':
                import os
                os.startfile(str(path.resolve())); return
            else:raise RuntimeError('Buka file secara manual pada sistem ini.')
            subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.status.set('Permintaan membuka file dikirim ke aplikasi sistem.')
        except Exception as e:self.error('Gagal membuka media',e)

    def error(self,title,e):
        self.status.set(f'{title}: {e}'); self.app.log('ERROR',f'{self.category} Workspace: {title}'); messagebox.showerror(title,str(e),parent=self.window)


