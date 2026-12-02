"""V6.0 module: performance."""
import csv
import hashlib
import io
import os
import platform
import queue
import secrets
import statistics
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import cryptography

from .dashboard import C
from .crypto import generate_keys, encrypt_file, decrypt_data, save_new, MAX_FILE_SIZE

SIZES = (1, 2, 5, 8, 10)
MIB = 1024 ** 2
METHOD = ('Enkripsi: baca input dan public key, RSA/AES, tulis .rsa. '
          'Dekripsi: baca .rsa dan private key berpassword, RSA/AES, autentikasi, hasil di RAM. '
          'Pembuatan data/kunci, hash, perbandingan dan penulisan hasil dekripsi tidak dihitung.')


def benchmark(sizes=SIZES, repeats=3, notify=lambda *args: None, cancel=None):
    if not 1 <= repeats <= 10 or not sizes or any(not isinstance(s, int) or not 1 <= s*MIB <= MAX_FILE_SIZE for s in sizes):
        raise ValueError('Ukuran atau jumlah pengulangan tidak valid.')
    rows = []
    stamp = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix='rsa_benchmark_') as temp:
        folder = Path(temp)
        password = secrets.token_urlsafe(24)
        public, private = generate_keys(folder, password)
        for size in sizes:
            if cancel is not None and cancel.is_set(): break
            data = os.urandom(size*MIB)
            source = folder / f'benchmark_{size}MiB.txt'  # arbitrary bytes, not a text document
            save_new(source, data)
            digest = hashlib.sha256(data).hexdigest()
            for i in range(1, repeats+1):
                if cancel is not None and cancel.is_set(): break
                out = folder / f'{size}_{i}.rsa'
                t = time.perf_counter_ns()
                encrypt_file(source, public, out)
                enc = (time.perf_counter_ns()-t)/1e6
                t = time.perf_counter_ns()
                name, restored = decrypt_data(out, private, password)
                dec = (time.perf_counter_ns()-t)/1e6
                valid = name == source.name and restored == data and hashlib.sha256(restored).hexdigest() == digest
                row = dict(timestamp_utc=stamp, size_mib=size, trial=i, input_bytes=len(data), encrypted_bytes=out.stat().st_size,
                           encrypt_ms=enc, decrypt_ms=dec, encrypt_mib_s=size*1000/enc, decrypt_mib_s=size*1000/dec,
                           integrity='IDENTIK' if valid else 'BERBEDA', python=platform.python_version(),
                           cryptography=cryptography.__version__, system=platform.platform(), machine=platform.machine(), method=METHOD)
                rows.append(row)
                out.unlink(); notify(row, len(rows), len(sizes)*repeats)
                if not valid: raise RuntimeError('Integritas benchmark gagal.')
            source.unlink()
    return rows


def summarize(rows):
    result=[]
    for size in sorted({r['size_mib'] for r in rows}):
        group=[r for r in rows if r['size_mib']==size]
        result.append((size,len(group),*(statistics.mean(r[k] for r in group) for k in ('encrypt_ms','decrypt_ms','encrypt_mib_s','decrypt_mib_s')),all(r['integrity']=='IDENTIK' for r in group)))
    return result


def export_csv(path, rows):
    if not rows: raise ValueError('Belum ada hasil benchmark.')
    buffer=io.StringIO(newline='')
    writer=csv.DictWriter(buffer,fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    return save_new(path,buffer.getvalue().encode('utf-8-sig'))


class PerformanceWorkspace:
    def __init__(self, app):
        self.app=a=app; self.rows=[]; self.running=False; self.cancel=threading.Event(); self.events=queue.Queue()
        w=self.window=tk.Toplevel(a.root); w.title('RSA Multimedia | Performance Analytics V6.0'); w.configure(bg=C['bg']); w.transient(a.root)
        w.geometry(f'{min(1050,w.winfo_screenwidth()-60)}x{min(760,w.winfo_screenheight()-80)}'); w.minsize(760,570)
        w.protocol('WM_DELETE_WINDOW', self.close)
        body=a.frame(w,C['bg']); body.pack(fill='both',expand=True,padx=16,pady=12)
        a.label(body,'Performance analytics',24,bold=True).pack(anchor='w')
        a.label(body,'Benchmark lokal • RSA-3072 / AES-256-GCM • data sintetis',10,C['muted']).pack(anchor='w')
        controls=a.frame(body,border=True); controls.pack(fill='x',pady=8)
        a.label(controls,'Pengulangan per ukuran',10).pack(side='left',padx=8)
        self.repeats=tk.StringVar(value='3'); ttk.Combobox(controls,textvariable=self.repeats,values=('1','3','5','10'),state='readonly',width=3).pack(side='left',padx=4)
        self.run_button=a.button(controls,'Jalankan benchmark',self.start,'Primary'); self.run_button.pack(side='left',padx=5,pady=6)
        self.stop_button=a.button(controls,'Hentikan',self.stop); self.stop_button.pack(side='left',padx=5); self.stop_button.configure(state='disabled')
        self.export_button=a.button(controls,'Ekspor CSV',self.export); self.export_button.pack(side='right',padx=8); self.export_button.configure(state='disabled')
        self.status=tk.StringVar(value='Siap. Ukuran uji: 1, 2, 5, 8, 10 MiB.')
        a.label(body,textvariable=self.status,size=10,color=C['teal'],wraplength=720).pack(anchor='w')
        self.progress=ttk.Progressbar(body,mode='determinate'); self.progress.pack(fill='x',pady=(4,8))
        self.canvas=tk.Canvas(body,bg=C['panel'],highlightthickness=1,highlightbackground=C['edge'],height=215); self.canvas.pack(fill='both',expand=True)
        self.canvas.bind('<Configure>',lambda _:self.draw())
        style=a.style; style.configure('Perf.Treeview',background=C['panel'],fieldbackground=C['panel'],foreground=C['text'],rowheight=25)
        style.configure('Perf.Treeview.Heading',background=C['sidebar'],foreground=C['text'],font=('Helvetica',10,'bold'))
        cols=('size','runs','enc','dec','enc_rate','dec_rate','integrity')
        self.table=ttk.Treeview(body,columns=cols,show='headings',height=5,style='Perf.Treeview')
        for col,title,width in zip(cols,('MiB','Uji','Enk. ms','Dek. ms','Enk. MiB/s','Dek. MiB/s','Integritas'),(60,55,100,100,110,110,110)):
            self.table.heading(col,text=title); self.table.column(col,width=width,minwidth=45,anchor='center')
        self.table.pack(fill='x',pady=8)
        a.label(body,METHOD,9,C['muted'],wraplength=720).pack(anchor='w')
        a.label(body,'CSV berisi setiap percobaan, bukan hanya rata-rata. Kunci dan data sementara dihapus saat benchmark berakhir normal.',9,C['amber'],wraplength=720).pack(anchor='w',pady=(3,0))

    def start(self):
        if self.running:return
        self.rows=[]; self.refresh(); self.cancel.clear(); self.running=True
        n=int(self.repeats.get()); self.progress.configure(maximum=n*len(SIZES),value=0)
        self.run_button.configure(state='disabled'); self.export_button.configure(state='disabled'); self.stop_button.configure(state='normal'); self.status.set('Membuat pasangan kunci benchmark sementara...')
        def work():
            try:
                benchmark(repeats=n,notify=lambda r,i,total:self.events.put(('row',r,i,total)),cancel=self.cancel)
                self.events.put(('done',self.cancel.is_set()))
            except Exception as exc:self.events.put(('error',str(exc)))
        self.worker=threading.Thread(target=work,daemon=True); self.worker.start(); self.window.after(80,self.poll)

    def stop(self):
        self.cancel.set(); self.status.set('Menghentikan setelah percobaan aktif...'); self.stop_button.configure(state='disabled')

    def close(self):
        if self.running:self.stop(); return
        self.window.destroy()

    def poll(self):
        while True:
            try:event=self.events.get_nowait()
            except queue.Empty:break
            if event[0]=='row':
                _,row,i,total=event; self.rows.append(row); self.progress.configure(value=i); self.status.set(f'{i}/{total} percobaan • {row["size_mib"]} MiB • {row["integrity"]}'); self.refresh()
            else:
                self.running=False; self.run_button.configure(state='normal'); self.stop_button.configure(state='disabled'); self.export_button.configure(state='normal' if self.rows else 'disabled')
                if event[0]=='error':self.status.set('Benchmark gagal: '+event[1]); self.app.log('ERROR','Benchmark gagal.')
                else:
                    self.status.set(f'{"Dihentikan (hasil parsial)" if event[1] else "Selesai"} • {len(self.rows)} percobaan.'); self.app.log('INFO',self.status.get())
        if self.running:self.window.after(80,self.poll)

    def refresh(self):
        self.table.delete(*self.table.get_children())
        for size,n,enc,dec,er,dr,ok in summarize(self.rows):self.table.insert('', 'end',values=(size,n,f'{enc:.3f}',f'{dec:.3f}',f'{er:.2f}',f'{dr:.2f}','IDENTIK' if ok else 'BERBEDA'))
        self.draw()

    def draw(self):
        cv=self.canvas; cv.delete('all'); w=cv.winfo_width(); h=cv.winfo_height()
        if w<100 or h<100:return
        cv.create_text(14,16,anchor='w',text='Rata-rata waktu (ms)',fill=C['text'],font=('Helvetica',12,'bold'))
        cv.create_rectangle(w-220,10,w-208,22,fill=C['blue'],outline=''); cv.create_text(w-202,16,anchor='w',text='Enkripsi',fill=C['muted'])
        cv.create_rectangle(w-110,10,w-98,22,fill=C['teal'],outline=''); cv.create_text(w-92,16,anchor='w',text='Dekripsi',fill=C['muted'])
        rows=summarize(self.rows)
        if not rows:cv.create_text(w/2,h/2,text='Jalankan benchmark untuk menampilkan data aktual.',fill=C['muted']);return
        left,right,top,bottom=58,w-16,39,h-31; scale=max(max(r[2:4]) for r in rows)*1.1
        for i in range(5):
            y=bottom-(bottom-top)*i/4; cv.create_line(left,y,right,y,fill=C['edge']); cv.create_text(left-6,y,anchor='e',text=f'{scale*i/4:.1f}',fill=C['muted'])
        cell=(right-left)/len(SIZES); bw=min(35,cell*.26)
        for size,n,enc,dec,*_ in rows:
            x=left+(SIZES.index(size)+.5)*cell
            for value,offset,color in ((enc,-bw,C['blue']),(dec,0,C['teal'])):
                y=bottom-(bottom-top)*value/scale; cv.create_rectangle(x+offset,y,x+offset+bw-2,bottom,fill=color,outline='')
            cv.create_text(x,bottom+15,text=f'{size} MiB',fill=C['muted'])

    def export(self):
        path=filedialog.asksaveasfilename(parent=self.window,title='Ekspor percobaan benchmark',defaultextension='.csv',initialfile='benchmark_rsa_v55.csv',filetypes=[('CSV','*.csv')])
        if not path:return
        try:export_csv(path,self.rows); self.status.set('CSV tersimpan: '+Path(path).name)
        except Exception as exc:messagebox.showerror('Ekspor gagal',str(exc),parent=self.window)


