"""V6.0 module: audio workspace."""
import hashlib
import io
import shutil
import subprocess
import tempfile
import time
import tkinter as tk
import wave
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog

from cryptography.exceptions import InvalidTag

from .dashboard import C, DOCS, ENC, DEC, format_size, normalize_extension
from .text_workspace import MAX_CONTAINER
from .crypto import (GROUPS, MAX_FILE_SIZE, HEADER_SIZE, read_limited,
                           encrypt_data, decrypt_data, save_restored, validate_name, save_new)

AUDIO_EXTS = GROUPS['Audio']
AUDIO_TYPES = [('Audio', tuple('*' + e for e in AUDIO_EXTS))]


def audio_preview(data):
    """Return actual PCM peak envelope and metadata; compressed formats stay opaque."""
    try:
        with wave.open(io.BytesIO(data), 'rb') as f:
            n, rate, channels, width = f.getnframes(), f.getframerate(), f.getnchannels(), f.getsampwidth()
            if width not in (1,2,3,4) or not n or not rate or not channels:
                raise ValueError('PCM tidak didukung')
            block = max(1, (n + 159)//160)
            peaks = []
            for _ in range(160):
                raw = f.readframes(block)
                if not raw: break
                # Exact peaks across channels; eight-bit PCM is unsigned.
                if width == 1:
                    peak = max(abs(x-128) for x in raw) / 128
                else:
                    peak = max(abs(int.from_bytes(raw[i:i+width], 'little', signed=True))
                               for i in range(0,len(raw)-width+1,width)) / (1 << (8*width-1))
                peaks.append(min(1,peak))
            return peaks, f'PCM WAV | {n/rate:.2f} s | {rate:,} Hz | {channels} kanal | {width*8}-bit'
    except (wave.Error, EOFError, ValueError, OSError):
        return None, 'Waveform PCM WAV tidak tersedia untuk format ini. Enkripsi tetap dapat dilakukan.'


def cipher_preview(blob):
    if len(blob) < HEADER_SIZE + 16 or blob[:8] != b'RSAFILE1':
        raise ValueError('Pilih file .rsa multimedia V4 atau lebih baru.')
    raw = blob[HEADER_SIZE:-16]
    if not raw: raise ValueError('Ciphertext kosong.')
    step = max(1,(len(raw)+159)//160)
    return [(x-128)/128 for x in raw[::step][:160]]


class AudioWorkspace:
    def __init__(self, app):
        self.app=app
        self.window=tk.Toplevel(app.root)
        self.window.title('RSA Multimedia | Audio Workspace V6.0')
        self.window.transient(app.root)
        self.window.configure(bg=C['bg'])
        self.window.geometry(f'{min(1080,self.window.winfo_screenwidth()-80)}x{min(760,self.window.winfo_screenheight()-100)}')
        self.window.minsize(680,580)
        self.original=self.source=self.reference=self.restored=None
        self.process=self.temp=self.poll_id=None
        self.enc_time=tk.StringVar(value='—'); self.dec_time=tk.StringVar(value='—')
        self.integrity=tk.StringVar(value='Belum diperiksa')
        self.status=tk.StringVar(value='Pilih audio asli atau buka file .rsa.')
        self.hashes=tk.StringVar(value='SHA-256 asli: —\nSHA-256 hasil: —')
        self.canvases={}; self.values={}; self.info={}; self.controls={}
        self.build()
        self.window.protocol('WM_DELETE_WINDOW', self.close)
        self.window.bind('<Destroy>', self.destroyed, add='+')

    def build(self):
        a=self.app
        body=a.frame(self.window,C['bg']); body.pack(fill='both',expand=True,padx=18,pady=10)
        head=a.frame(body,C['bg']); head.pack(fill='x',pady=(0,6))
        a.button(head,'Tutup workspace',self.close).pack(side='right')
        a.label(head,'Audio cryptography',24,bold=True).pack(anchor='w')
        a.label(head,'RSA-3072 / OAEP-SHA-256 + AES-256-GCM • Maks. 10 MiB',10,C['muted']).pack(anchor='w')
        metrics=a.frame(body,C['bg']); metrics.pack(fill='x',pady=(0,6))
        for i,(title,var) in enumerate([('ENKRIPSI (ms)',self.enc_time),('DEKRIPSI (ms)',self.dec_time),('INTEGRITAS',self.integrity)]):
            metrics.columnconfigure(i,weight=1,uniform='metric')
            card=a.frame(metrics,border=True); card.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(card,title,9,C['muted'],True).pack(anchor='w',padx=10,pady=(5,1))
            a.label(card,size=14,color=C['teal'],bold=True,textvariable=var).pack(anchor='w',padx=10,pady=(0,5))
        for key,title,color in [('original','01 / AUDIO ASLI','#60A5FA'),('cipher','02 / CIPHERTEXT — sampel byte',C['amber']),('restored','03 / HASIL DEKRIPSI',C['teal'])]:
            card=a.frame(body,border=True); card.pack(fill='both',expand=True,pady=3)
            line=a.frame(card); line.pack(fill='x',padx=9,pady=(5,1))
            a.label(line,title,11,color,True).pack(side='left')
            controls=a.frame(line); controls.pack(side='right')
            specs = {'original':[('Pilih audio',self.choose_audio,None),('Putar',lambda:self.play('original'),'play_original'),('Enkripsi',self.encrypt,'encrypt')],
                     'cipher':[('Buka .rsa',self.open_cipher,None),('Dekripsi',self.decrypt,'decrypt')],
                     'restored':[('Putar',lambda:self.play('restored'),'play_restored'),('Simpan audio',self.save,'save'),('Reset',self.reset,None)]}[key]
            for text,command,ident in specs:
                btn=a.button(controls,text,command,'Primary' if ident in ('encrypt','decrypt','save') else 'Secondary'); btn.pack(side='left',padx=2)
                if ident:self.controls[ident]=btn; btn.configure(state='disabled')
            self.info[key]=tk.StringVar(value='Belum ada data')
            a.label(card,size=9,color=C['muted'],textvariable=self.info[key],wraplength=800).pack(side='bottom',fill='x',padx=9,pady=3)
            canvas=tk.Canvas(card,bg=C['log'],height=46,highlightthickness=0)
            canvas.pack(fill='both',expand=True,padx=9,pady=3)
            self.canvases[key]=canvas; self.values[key]=None
            canvas.bind('<Configure>',lambda e,k=key:self.render(k))
        footer=a.frame(body,border=True); footer.pack(fill='x',pady=(5,0))
        a.button(footer,'Hentikan audio',self.stop).pack(side='right',padx=6,pady=5)
        a.label(footer,size=9,color=C['muted'],textvariable=self.hashes,wraplength=670).pack(anchor='w',padx=9,pady=5)
        a.label(body,size=10,color=C['muted'],textvariable=self.status,wraplength=850).pack(fill='x',pady=(4,0))
        a.label(body,'Waveform: PCM WAV. Pemutaran tergantung codec sistem. Waktu backend; dekripsi tanpa dialog dan penyimpanan.',9,C['muted'],wraplength=850).pack(fill='x')

    def render(self,key):
        c=self.canvases[key]; c.delete('all'); w,h=c.winfo_width(),c.winfo_height()
        values=self.values[key]
        if not values:
            c.create_text(w/2,h/2,text='Preview belum tersedia',fill=C['muted'],font=('Helvetica',10)); return
        color={'original':'#60A5FA','cipher':C['amber'],'restored':C['teal']}[key]
        mid=h/2; c.create_line(4,mid,w-4,mid,fill=C['edge'])
        for i,value in enumerate(values):
            x=5+(i+.5)*max(1,w-10)/len(values); amp=max(1,abs(value)*max(1,mid-4))
            if key=='cipher': c.create_line(x,mid,x,mid-value*max(1,mid-4),fill=color,width=2)
            else:c.create_line(x,mid-amp,x,mid+amp,fill=color,width=2)

    def show(self,key,values=None,info='Belum ada data'):
        self.values[key]=values; self.info[key].set(info); self.render(key)

    def enable(self,ident,value):self.controls[ident].configure(state='normal' if value else 'disabled')

    def clear_result(self):
        self.stop(); self.restored=None; self.show('restored'); self.dec_time.set('—'); self.integrity.set('Belum diperiksa')
        self.enable('save',False); self.enable('play_restored',False)
        self.hashes.set('SHA-256 asli: '+(hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—')+'\nSHA-256 hasil: —')

    def reset(self):
        self.original=self.source=self.reference=None
        self.show('original'); self.show('cipher'); self.clear_result(); self.enc_time.set('—')
        for ident in ('encrypt','decrypt','play_original'):self.enable(ident,False)
        self.status.set('Workspace dikosongkan. File di disk tidak dihapus.')

    def choose_audio(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(DOCS),title='Pilih audio asli',filetypes=AUDIO_TYPES)
        if not path:return
        try:
            p=Path(path); validate_name(p.name)
            if p.suffix.lower() not in AUDIO_EXTS:raise ValueError('Pilih format audio yang didukung.')
            data=read_limited(p,MAX_FILE_SIZE)
            if not data:raise ValueError('File kosong.')
            values,meta=audio_preview(data)
            self.reset(); self.original=(p.name,data); self.show('original',values,f'{p.name} | {format_size(len(data))} | {meta}')
            self.enable('encrypt',True); self.enable('play_original',True); self.status.set('Audio dipilih. Klik Enkripsi.')
        except Exception as e:self.error('Gagal membuka audio',e)

    def key(self,private=False):
        return filedialog.askopenfilename(parent=self.window,initialdir=str(self.app.key_folder),title='Pilih private key' if private else 'Pilih public key',filetypes=[('PEM','*.pem')])

    def destination(self,folder,stem,suffix):
        path=filedialog.asksaveasfilename(parent=self.window,initialdir=str(folder),initialfile=stem,defaultextension=suffix,filetypes=[(suffix[1:].upper(),'*'+suffix)])
        if not path:return None
        p=normalize_extension(path,suffix)
        if p.exists():raise FileExistsError('File tujuan sudah ada. Gunakan nama baru.')
        return p

    def show_cipher(self,path,reference=None):
        blob=read_limited(path,MAX_CONTAINER); values=cipher_preview(blob)
        self.source=Path(path); self.reference=reference; self.clear_result()
        self.show('cipher',values,f'{self.source.name} | {format_size(len(blob))} | {len(values)} sampel byte AES; bukan waveform audio')
        self.enable('decrypt',True)

    def encrypt(self):
        if self.original is None:return
        try:
            name,data=self.original; key=self.key()
            if not key:return
            out=self.destination(ENC,name,'.rsa')
            if out is None:return
            start=time.perf_counter(); encrypt_data(data,name,key,out); elapsed=(time.perf_counter()-start)*1000
            self.show_cipher(out,data); self.enc_time.set(f'{elapsed:.3f}'); self.status.set(f'Enkripsi berhasil: {out.name}')
            self.app.log('OK',f'Audio Workspace: enkripsi {out.name} | {elapsed:.3f} ms')
        except Exception as e:self.error('Enkripsi gagal',e)

    def open_cipher(self):
        path=filedialog.askopenfilename(parent=self.window,initialdir=str(ENC),title='Buka file .rsa berisi audio',filetypes=[('RSA','*.rsa')])
        if not path:return
        try:
            self.show_cipher(path); self.original=None; self.show('original'); self.enc_time.set('—')
            self.enable('encrypt',False); self.enable('play_original',False)
            self.status.set('File dibuka; format asli baru diketahui setelah autentikasi dan dekripsi.')
        except Exception as e:self.error('Gagal membuka ciphertext',e)

    def decrypt(self):
        if self.source is None:return
        key=self.key(True)
        if not key:return
        password=simpledialog.askstring('Private key','Masukkan password private key:',show='*',parent=self.window)
        if password is None:return
        self.clear_result()
        try:
            start=time.perf_counter(); name,data=decrypt_data(self.source,key,password); elapsed=(time.perf_counter()-start)*1000
            if Path(name).suffix.lower() not in AUDIO_EXTS:raise ValueError('Isi bukan audio. Gunakan menu Dekripsi file.')
            values,meta=audio_preview(data); self.restored=(name,data)
            self.show('restored',values,f'{name} | {format_size(len(data))} | {meta}')
            self.dec_time.set(f'{elapsed:.3f}'); digest=hashlib.sha256(data).hexdigest(); original=hashlib.sha256(self.reference).hexdigest() if self.reference is not None else '—'
            result=('IDENTIK' if data==self.reference and digest==original else 'BERBEDA') if self.reference is not None else 'Tag GCM valid'
            self.integrity.set(result); self.hashes.set(f'SHA-256 asli: {original}\nSHA-256 hasil: {digest}')
            self.enable('save',True); self.enable('play_restored',True)
            self.status.set(f'Dekripsi berhasil. {result}.'); self.app.log('OK',f'Audio Workspace: dekripsi {name} | {elapsed:.3f} ms | {result}')
        except InvalidTag:self.error('Dekripsi gagal','Autentikasi AES-GCM gagal. File mungkin rusak atau diubah.')
        except Exception as e:self.error('Dekripsi gagal',e)

    def save(self):
        if self.restored is None:return
        try:
            name,data=self.restored; p=Path(name); out=self.destination(DEC,p.stem+'_workspace_hasil',p.suffix)
            if out is None:return
            save_restored(out,name,data); self.status.set(f'Hasil tersimpan: {out.name}'); self.app.log('OK',f'Audio Workspace: hasil tersimpan {out.name}')
        except Exception as e:self.error('Gagal menyimpan',e)

    def play(self,kind):
        item=self.original if kind=='original' else self.restored
        if item is None:return
        self.stop()
        try:
            afplay=shutil.which('afplay'); ffplay=shutil.which('ffplay')
            if not afplay and not ffplay:raise RuntimeError('Pemutar sistem tidak tersedia. Gunakan macOS afplay atau ffplay.')
            name,data=item; self.temp=tempfile.TemporaryDirectory(prefix='rsa-audio-')
            p=Path(self.temp.name)/('preview'+Path(name).suffix); save_new(p,data)
            command=[afplay,str(p)] if afplay else [ffplay,'-nodisp','-autoexit','-loglevel','error',str(p)]
            self.process=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.status.set(f'Memutar {name} …'); self.poll_id=self.window.after(150,self.poll)
        except Exception as e:self.stop(); self.error('Pemutaran gagal',e)

    def poll(self):
        self.poll_id=None
        if self.process is None:return
        code=self.process.poll()
        if code is None:self.poll_id=self.window.after(150,self.poll); return
        self.stop(); self.status.set('Pemutaran selesai.' if code==0 else 'Pemutaran gagal. Codec mungkin tidak didukung sistem.')

    def stop(self):
        if self.poll_id is not None:
            try:self.window.after_cancel(self.poll_id)
            except tk.TclError:pass
            self.poll_id=None
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:self.process.wait(timeout=.5)
                except subprocess.TimeoutExpired:self.process.kill(); self.process.wait()
            self.process=None
        if self.temp is not None:self.temp.cleanup(); self.temp=None

    def close(self):self.stop(); self.window.destroy()
    def destroyed(self,event):
        if event.widget is self.window:self.stop()
    def error(self,title,e):
        self.status.set(f'{title}: {e}'); self.app.log('ERROR',f'Audio Workspace: {title}'); messagebox.showerror(title,str(e),parent=self.window)


