"""V6.0 module: security."""
import csv
import io
import queue
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from cryptography.exceptions import InvalidTag
from . import crypto as crypto
from .test_crypto import MediaTests

from .dashboard import C


class ExtraTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='rsa_security_')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.folder = Path(cls.temp.name)
        cls.password = 'temporary-security-test-only'
        cls.pub, cls.priv = crypto.generate_keys(cls.folder/'keys', cls.password)

    def roundtrip(self, name):
        # Deliberately synthetic bytes: backend is format-agnostic, not a codec.
        data = bytes(range(256))*32
        src = crypto.save_new(self.folder/name, data)
        enc = crypto.encrypt_file(src, self.pub, self.folder/(name+'.rsa'))
        actual_name, restored = crypto.decrypt_data(enc, self.priv, self.password)
        self.assertEqual(actual_name, name)
        self.assertEqual(restored, data)
        dest = crypto.save_restored(self.folder/('restored_'+name), actual_name, restored)
        self.assertEqual(dest.read_bytes(), data)

    def test_docx_bytes(self): self.roundtrip('sample.docx')
    def test_mp4_bytes(self): self.roundtrip('sample.mp4')
    def test_mov_bytes(self): self.roundtrip('sample.mov')

    def test_nonce_tamper(self):
        p = crypto.encrypt_text('test', self.pub, self.folder/'nonce.rsa')
        blob = bytearray(p.read_bytes()); blob[crypto.HEADER_SIZE-1] ^= 1
        p.write_bytes(blob)
        with self.assertRaises(InvalidTag): crypto.decrypt_data(p, self.priv, self.password)

    def test_truncated(self):
        p = crypto.encrypt_text('test', self.pub, self.folder/'truncated.rsa')
        p.write_bytes(p.read_bytes()[:crypto.HEADER_SIZE-1])
        with self.assertRaises(ValueError): crypto.decrypt_data(p, self.priv, self.password)

    def test_restored_no_overwrite(self):
        p = crypto.save_new(self.folder/'existing.txt', b'keep')
        with self.assertRaises(FileExistsError): crypto.save_restored(p, 'test.txt', b'new')
        self.assertEqual(p.read_bytes(), b'keep')

    def test_restored_extension(self):
        p = self.folder/'wrong.pdf'
        with self.assertRaises(ValueError): crypto.save_restored(p, 'test.txt', b'new')
        self.assertFalse(p.exists())

    def test_key_no_overwrite(self):
        before = (self.pub.read_bytes(), self.priv.read_bytes())
        with self.assertRaises(FileExistsError): crypto.generate_keys(self.pub.parent, self.password)
        self.assertEqual(before, (self.pub.read_bytes(), self.priv.read_bytes()))


LABELS = {
    'test_text_file':'File teks UTF-8', 'test_png':'Gambar PNG', 'test_wav':'Audio WAV',
    'test_direct_text':'Teks langsung Unicode', 'test_pdf':'Pemulihan byte PDF',
    'test_boundary_exact':'Batas tepat 10 MiB', 'test_over_limit':'Penolakan > 10 MiB',
    'test_wrong_password':'Penolakan password salah', 'test_wrong_key':'Penolakan private key salah',
    'test_tamper':'Deteksi perubahan tag GCM', 'test_randomness':'Ciphertext berbeda untuk pesan sama',
    'test_no_overwrite':'Proteksi ciphertext yang sudah ada', 'test_legacy':'Kompatibilitas RSAPDF01',
    'test_unsupported':'Penolakan ekstensi asing', 'test_unsafe_name':'Penolakan nama file tidak aman',
    'test_empty':'Penolakan pesan kosong', 'test_docx_bytes':'DOCX (byte sintetis)',
    'test_mp4_bytes':'MP4 (byte sintetis)', 'test_mov_bytes':'MOV (byte sintetis)',
    'test_nonce_tamper':'Deteksi perubahan nonce', 'test_truncated':'Penolakan ciphertext terpotong',
    'test_restored_no_overwrite':'Proteksi hasil dekripsi yang sudah ada',
    'test_restored_extension':'Penolakan ekstensi hasil berbeda', 'test_key_no_overwrite':'Proteksi pasangan kunci lama',
}


def build_suite():
    loader = unittest.TestLoader()
    return unittest.TestSuite([loader.loadTestsFromTestCase(MediaTests), loader.loadTestsFromTestCase(ExtraTests)])


class ReportingResult(unittest.TestResult):
    def __init__(self, notify, stamp):
        super().__init__(); self.notify=notify; self.stamp=stamp; self.rows=[]; self.starts={}
    def startTest(self, test):
        super().startTest(test); self.starts[test.id()]=time.perf_counter()
    def record(self, test, status, detail):
        test_id=test.id(); name=getattr(test,'_testMethodName',test_id)
        started=self.starts.pop(test_id,None)
        row=dict(timestamp_utc=self.stamp, test_id=test_id, test=LABELS.get(name,name), status=status,
                 duration_ms=round((time.perf_counter()-started)*1000,3) if started is not None else '', detail=detail)
        self.rows.append(row); self.notify(row)
    def addSuccess(self,test):
        super().addSuccess(test); self.record(test,'PASS','Seluruh assertion lulus.')
    def addFailure(self,test,err):
        super().addFailure(test,err); self.record(test,'FAIL',err[0].__name__)
    def addError(self,test,err):
        super().addError(test,err); self.record(test,'ERROR',err[0].__name__)
    def addSkip(self,test,reason):
        super().addSkip(test,reason); self.record(test,'SKIP',str(reason))


def run_security_tests(notify=lambda row: None):
    suite=build_suite(); total=suite.countTestCases()
    result=ReportingResult(notify,datetime.now(timezone.utc).isoformat())
    suite.run(result)
    # Setup errors may prevent individual tests from running; don't report them as passes.
    return result.rows, total, result.wasSuccessful() and len(result.rows)==total and all(r['status']=='PASS' for r in result.rows)


def export_security_csv(path, rows):
    if not rows: raise ValueError('Belum ada hasil pengujian.')
    buf=io.StringIO(newline=''); writer=csv.DictWriter(buf,fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    return crypto.save_new(path,buf.getvalue().encode('utf-8-sig'))


class SecurityWorkspace:
    def __init__(self, app):
        self.app=a=app; self.rows=[]; self.running=False; self.events=queue.Queue(); self.total=build_suite().countTestCases()
        w=self.window=tk.Toplevel(a.root); w.title('RSA Multimedia | Security Testing V6.0'); w.configure(bg=C['bg']); w.transient(a.root)
        w.geometry(f'{min(960,w.winfo_screenwidth()-60)}x{min(690,w.winfo_screenheight()-80)}'); w.minsize(730,490); w.protocol('WM_DELETE_WINDOW',self.close)
        body=a.frame(w,C['bg']); body.pack(fill='both',expand=True,padx=16,pady=12)
        a.label(body,'Security testing center',24,bold=True).pack(anchor='w')
        a.label(body,'Uji regresi backend • pasangan kunci sementara • tanpa mengubah file pengguna',10,C['muted']).pack(anchor='w')
        metrics=a.frame(body,C['bg']); metrics.pack(fill='x',pady=10); self.metrics={}
        for i,(key,title,color) in enumerate([('total','TOTAL UJI',C['text']),('pass','PASS',C['teal']),('fail','FAIL / ERROR',C['red']),('pending','BELUM LULUS / SKIP',C['amber'])]):
            metrics.columnconfigure(i,weight=1,uniform='metric'); box=a.frame(metrics,border=True); box.grid(row=0,column=i,sticky='nsew',padx=3)
            a.label(box,title,9,C['muted'],True).pack(anchor='w',padx=10,pady=(8,0)); var=tk.StringVar(value='0'); self.metrics[key]=var
            a.label(box,size=23,color=color,bold=True,textvariable=var).pack(anchor='w',padx=10,pady=(0,8))
        controls=a.frame(body,border=True); controls.pack(fill='x',pady=(0,8))
        self.run_button=a.button(controls,'Jalankan semua pengujian',self.start,'Primary'); self.run_button.pack(side='left',padx=8,pady=7)
        self.export_button=a.button(controls,'Ekspor CSV',self.export); self.export_button.pack(side='right',padx=8); self.export_button.configure(state='disabled')
        self.status=tk.StringVar(value='Siap. Klik Jalankan semua pengujian.'); a.label(body,textvariable=self.status,size=11,color=C['teal'],wraplength=690).pack(anchor='w')
        self.progress=ttk.Progressbar(body,mode='determinate',maximum=self.total); self.progress.pack(fill='x',pady=6)
        tablebox=a.frame(body,border=True); tablebox.pack(fill='both',expand=True)
        a.style.configure('Security.Treeview',background=C['panel'],fieldbackground=C['panel'],foreground=C['text'],rowheight=26)
        a.style.configure('Security.Treeview.Heading',background=C['sidebar'],foreground=C['text'],font=('Helvetica',10,'bold'))
        self.table=ttk.Treeview(tablebox,columns=('test','status','ms','detail'),show='headings',style='Security.Treeview',height=9)
        for col,title,width in [('test','Skenario pengujian',330),('status','Status',85),('ms','ms',75),('detail','Keterangan',210)]:
            self.table.heading(col,text=title); self.table.column(col,width=width,minwidth=55,anchor='w' if col in ('test','detail') else 'center')
        for tag,color in [('PASS',C['teal']),('FAIL',C['red']),('ERROR',C['red']),('SKIP',C['amber'])]: self.table.tag_configure(tag,foreground=color)
        scroll=ttk.Scrollbar(tablebox,orient='vertical',command=self.table.yview); scroll.pack(side='right',fill='y'); self.table.configure(yscrollcommand=scroll.set); self.table.pack(side='left',fill='both',expand=True)
        a.label(body,'DOCX/MP4/MOV: pemulihan byte sintetis, bukan validasi format. PDF dapat menggunakan fixture minimal. Hasil PASS bukan audit keamanan atau pengujian GUI.',9,C['amber'],wraplength=680).pack(anchor='w',pady=(8,0))
        self.refresh()

    def refresh(self):
        passed=sum(r['status']=='PASS' for r in self.rows); failed=sum(r['status'] in ('FAIL','ERROR') for r in self.rows)
        for key,value in [('total',self.total),('pass',passed),('fail',failed),('pending',max(0,self.total-passed-failed))]: self.metrics[key].set(str(value))
        self.progress.configure(value=min(self.total,len(self.rows)))

    def start(self):
        if self.running:return
        self.rows=[]; self.app.security_rows=[]; self.table.delete(*self.table.get_children()); self.refresh(); self.running=True
        self.run_button.configure(state='disabled'); self.export_button.configure(state='disabled'); self.status.set('Menyiapkan kunci dan data uji sementara...')
        def work():
            try:
                rows,total,ok=run_security_tests(lambda r:self.events.put(('row',r)))
                self.events.put(('done',ok))
            except Exception as exc:self.events.put(('error',type(exc).__name__))
        self.worker=threading.Thread(target=work,daemon=True); self.worker.start(); self.window.after(60,self.poll)

    def poll(self):
        while True:
            try:event=self.events.get_nowait()
            except queue.Empty:break
            if event[0]=='row':
                r=event[1]; self.rows.append(r); self.table.insert('','end',values=(r['test'],r['status'],r['duration_ms'],r['detail']),tags=(r['status'],)); self.refresh(); self.status.set(f'{len(self.rows)}/{self.total} hasil tercatat • {r["status"]}')
            else:
                self.running=False; self.app.security_rows=list(self.rows); self.run_button.configure(state='normal'); self.export_button.configure(state='normal' if self.rows else 'disabled')
                ok=event[0]=='done' and event[1]
                msg=f'{self.total}/{self.total} PASS — seluruh uji selesai.' if ok else ('Pengujian tidak seluruhnya lulus. Periksa tabel.' if event[0]=='done' else 'Pengujian terhenti: '+event[1])
                self.status.set(msg); self.app.log('OK' if ok else 'WARN',msg)
        if self.running:self.window.after(60,self.poll)

    def close(self):
        if self.running:self.status.set('Pengujian berjalan. Tutup setelah selesai agar file sementara dapat dibersihkan.'); return
        self.window.destroy()

    def export(self):
        path=filedialog.asksaveasfilename(parent=self.window,title='Ekspor hasil pengujian',defaultextension='.csv',initialfile='security_tests_v56.csv',filetypes=[('CSV','*.csv')])
        if not path:return
        try:export_security_csv(path,self.rows); self.status.set('CSV tersimpan: '+Path(path).name)
        except Exception as exc:messagebox.showerror('Ekspor gagal',str(exc),parent=self.window)


