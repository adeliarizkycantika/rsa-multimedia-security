"""V6.0 module: report."""
import csv
import hashlib
import io
import math
import statistics
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape
import tkinter as tk
from tkinter import filedialog, messagebox
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from reportlab.graphics.shapes import Drawing, Rect, String, Line
from .security import build_suite, LABELS
from .performance import METHOD, SIZES
from .dashboard import C, BASE
from .crypto import save_new

REPORTS = BASE / 'reports'
BENCH_FIELDS = 'timestamp_utc size_mib trial input_bytes encrypted_bytes encrypt_ms decrypt_ms encrypt_mib_s decrypt_mib_s integrity python cryptography system machine method'.split()
SEC_FIELDS = 'timestamp_utc test_id test status duration_ms detail'.split()
EXPECTED = {t.id().split('.')[-1] for group in build_suite() for t in group}
NAVY = colors.HexColor('#142136'); BLUE = colors.HexColor('#2865C7'); TEAL = colors.HexColor('#087F72')
MUTED = colors.HexColor('#50627A'); LIGHT = colors.HexColor('#EDF3FA'); RED = colors.HexColor('#A52B40')


def read_csv(path, fields):
    with Path(path).open('rb') as f:
        raw = f.read(2_000_001)
    if len(raw) > 2_000_000: raise ValueError('CSV melebihi batas 2 MB.')
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''))
    if not reader.fieldnames or not set(fields).issubset(reader.fieldnames) or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError('Kolom CSV tidak sesuai dengan ekspor V5.5/V5.6.')
    rows = list(reader)
    if not rows or len(rows)>500 or any(None in r or any(r.get(k) is None for k in fields) for r in rows):
        raise ValueError('CSV kosong, terlalu banyak baris, atau baris tidak lengkap.')
    for r in rows:
        stamp = datetime.fromisoformat(r['timestamp_utc'])
        if stamp.tzinfo is None: raise ValueError('Timestamp harus memiliki zona waktu.')
    if len({r['timestamp_utc'] for r in rows}) != 1: raise ValueError('Gunakan satu sesi ekspor per CSV.')
    return rows, hashlib.sha256(raw).hexdigest()


def number(value, positive=False):
    v=float(value)
    if not math.isfinite(v) or v<0 or (positive and v<=0) or v>1e12: raise ValueError('Nilai numerik tidak valid.')
    return v


def load_results(bench_path, sec_path):
    b,bhash=read_csv(bench_path,BENCH_FIELDS); s,shash=read_csv(sec_path,SEC_FIELDS)
    seen=set()
    for r in b:
        size,trial=int(r['size_mib']),int(r['trial'])
        if size not in SIZES or not 1<=trial<=10 or (size,trial) in seen: raise ValueError('Ukuran, percobaan, atau duplikasi benchmark tidak valid.')
        seen.add((size,trial)); r['size_mib']=size; r['trial']=trial
        if int(r['input_bytes'])!=size*1024**2 or int(r['encrypted_bytes'])<=int(r['input_bytes']): raise ValueError('Ukuran byte benchmark tidak konsisten.')
        for k in ('encrypt_ms','decrypt_ms','encrypt_mib_s','decrypt_mib_s'):r[k]=number(r[k],True)
        for prefix in ('encrypt','decrypt'):
            if not math.isclose(r[prefix+'_mib_s'],size*1000/r[prefix+'_ms'],rel_tol=0.001):raise ValueError('Throughput tidak konsisten dengan waktu.')
        if r['integrity'] not in ('IDENTIK','BERBEDA'):raise ValueError('Status integritas tidak dikenal.')
    for k in ('python','cryptography','system','machine','method'):
        if len({r[k] for r in b})!=1:raise ValueError('Metadata benchmark tidak konsisten.')
    if b[0]['method']!=METHOD:raise ValueError('Metodologi CSV tidak cocok dengan V5.5.')
    groups=[]
    for size in sorted({r['size_mib'] for r in b}):
        g=[r for r in b if r['size_mib']==size]
        groups.append((size,len(g),*(statistics.mean(r[k] for r in g) for k in ('encrypt_ms','decrypt_ms','encrypt_mib_s','decrypt_mib_s')),sum(r['integrity']=='IDENTIK' for r in g)))
    complete_b=all({i for z,i in seen if z==size}==set(range(1,max(i for _,i in seen)+1)) for size in SIZES)
    seen_tests=set()
    for r in s:
        test=r['test_id'].split('.')[-1]
        if test in seen_tests:raise ValueError('Duplikasi pengujian keamanan.')
        seen_tests.add(test); r['key']=test
        if r['status'] not in ('PASS','FAIL','ERROR','SKIP'):raise ValueError('Status pengujian tidak dikenal.')
        r['duration_ms']=number(r['duration_ms']) if r['duration_ms']!='' else None
        # Setup errors are not test methods and never count as passes.
        if test not in EXPECTED and r['status']!='ERROR':raise ValueError('ID pengujian tidak dikenal.')
    passed=sum(r['key'] in EXPECTED and r['status']=='PASS' for r in s)
    identical=sum(r['integrity']=='IDENTIK' for r in b)
    missing=EXPECTED-seen_tests
    return dict(b=b,s=s,groups=groups,complete_b=complete_b,passed=passed,identical=identical,missing=missing,
                bhash=bhash,shash=shash,bname=Path(bench_path).name,sname=Path(sec_path).name)


def verdict(d):
    if any(r['status'] in ('FAIL','ERROR') for r in d['s']) or d['identical']!=len(d['b']):return 'ADA KEGAGALAN - perlu ditindaklanjuti.'
    if not d['complete_b'] or d['passed']!=len(EXPECTED):return 'DATA BELUM LENGKAP - belum semua skenario lulus.'
    return 'Seluruh hasil benchmark tercatat identik dan 24 uji yang diharapkan lulus.'


def chart(groups):
    w,h=480,172; d=Drawing(w,h); left,bottom,top=49,25,137
    maxv=max(max(g[2:4]) for g in groups)*1.1
    for i in range(5):
        y=bottom+(top-bottom)*i/4
        d.add(Line(left,y,w-12,y,strokeColor=colors.HexColor('#D8E2EE'),strokeWidth=.5))
        d.add(String(left-5,y-3,f'{maxv*i/4:.2f}',fontSize=8,textAnchor='end',fillColor=MUTED))
    d.add(String(8,150,'ms',fontSize=9,fillColor=MUTED))
    for x,c,t in [(278,BLUE,'Enkripsi'),(374,TEAL,'Dekripsi')]:
        d.add(Rect(x,151,9,9,fillColor=c,strokeColor=None));d.add(String(x+13,151,t,fontSize=9,fillColor=NAVY))
    cell=(w-left-12)/len(groups); bw=min(28,cell*.29)
    for i,g in enumerate(groups):
        x=left+(i+.5)*cell
        for v,off,c in [(g[2],-bw,BLUE),(g[3],0,TEAL)]:
            d.add(Rect(x+off,bottom,bw-2,v/maxv*(top-bottom),fillColor=c,strokeColor=None))
        d.add(String(x,9,f'{g[0]} MiB',fontSize=9,textAnchor='middle',fillColor=NAVY))
    return d


def build_pdf(data):
    d=data; buf=io.BytesIO(); doc=SimpleDocTemplate(buf,pagesize=A4,rightMargin=48,leftMargin=48,topMargin=54,bottomMargin=48,title='RSA Multimedia Security - Laporan Pengujian',author='RSA Multimedia Security V6.0')
    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name='TitleR',fontName='Helvetica-Bold',fontSize=23,leading=27,textColor=NAVY,spaceAfter=8))
    styles.add(ParagraphStyle(name='HeadR',fontName='Helvetica-Bold',fontSize=13,leading=16,textColor=BLUE,spaceBefore=12,spaceAfter=6))
    styles.add(ParagraphStyle(name='BodyR',fontName='Helvetica',fontSize=9.5,leading=14,textColor=NAVY,spaceAfter=6,splitLongWords=True))
    styles.add(ParagraphStyle(name='SmallR',parent=styles['BodyR'],fontSize=8,leading=11,textColor=MUTED))
    styles.add(ParagraphStyle(name='CellR',parent=styles['BodyR'],fontSize=8.5,leading=11,spaceAfter=0))
    def p(text,style='BodyR'):return Paragraph(escape(str(text)),styles[style])
    def tbl(rows,widths,pad=7):
        t=Table(rows,colWidths=widths,repeatRows=1,hAlign='LEFT');t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('TEXTCOLOR',(0,0),(-1,0),colors.white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTNAME',(0,1),(-1,-1),'Helvetica'),('FONTSIZE',(0,0),(-1,-1),8.5),('ROWBACKGROUNDS',(0,1),(-1,-1),[LIGHT,colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),pad),('TOPPADDING',(0,0),(-1,-1),pad),('LINEBELOW',(0,-1),(-1,-1),.5,colors.HexColor('#D8E2EE'))]));return t
    def frame(canvas,doc):
        W,H=A4;canvas.setFillColor(NAVY);canvas.rect(0,H-31,W,31,fill=1,stroke=0);canvas.setFillColor(colors.white);canvas.setFont('Helvetica-Bold',9);canvas.drawString(48,H-20,'RSA MULTIMEDIA SECURITY   /   V6.0');canvas.setFillColor(MUTED);canvas.setFont('Helvetica',8);canvas.drawString(48,27,'Laporan akademis | Data CSV lokal, bukan audit keamanan');canvas.drawRightString(W-48,27,f'Halaman {doc.page}')
    b=d['b'];s=d['s']; story=[p('Laporan pengujian kriptografi','TitleR'),p('Dibuat (UTC): '+datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),'SmallR'),p(verdict(d)),tbl([['Benchmark identik','Uji keamanan lulus','Skenario belum lulus'],[f"{d['identical']}/{len(b)}",f"{d['passed']}/{len(EXPECTED)}",str(len(EXPECTED)-d['passed'])]],[166,166,166]),p('01 / Lingkungan dan metodologi','HeadR'),p('RSA-3072 dengan OAEP SHA-256 melindungi kunci AES. AES-256-GCM mengenkripsi data dan metadata; tag GCM mendeteksi perubahan. Batas input 10 MiB.'),p(f"Benchmark: Python {b[0]['python'][:40]} | cryptography {b[0]['cryptography'][:40]} | {b[0]['machine'][:40]} | {b[0]['system'][:180]}"),p('Benchmark memakai data sintetis dan pasangan kunci sementara. '+METHOD,'SmallR'),p('02 / Rata-rata waktu pemrosesan','HeadR'),chart(d['groups'])]
    rows=[['MiB','Uji','Enk. ms','Dek. ms','Enk. MiB/s','Dek. MiB/s','Identik']]
    for g in d['groups']:rows.append([str(g[0]),str(g[1]),*(f'{v:.3f}' for v in g[2:6]),f'{g[6]}/{g[1]}'])
    story += [tbl(rows,[48,42,75,75,90,90,78]),Spacer(1,7),p('Throughput: rata-rata throughput setiap percobaan. Waktu enkripsi dan dekripsi mencakup operasi I/O yang berbeda. CSV tidak mencatat target pengulangan; kelengkapan dinilai dari ukuran dan urutan percobaan yang tercatat.','SmallR'),PageBreak(),p('03 / Pengujian keamanan','TitleR'),p(f"PASS: {d['passed']} / {len(EXPECTED)} skenario yang diharapkan. FAIL: {sum(r['status']=='FAIL' for r in s)} | ERROR: {sum(r['status']=='ERROR' for r in s)} | SKIP: {sum(r['status']=='SKIP' for r in s)} | Belum tercatat: {len(d['missing'])}.")]
    rows=[['No.','Skenario','Status','Waktu (ms)']]
    for i,r in enumerate(s,1):rows.append([str(i),p(LABELS.get(r['key'],'Kesalahan persiapan pengujian'),'CellR'),r['status'],'-' if r['duration_ms'] is None else f"{r['duration_ms']:.3f}"])
    for key in sorted(d['missing']):rows.append([str(len(rows)),p(LABELS.get(key,key),'CellR'),'BELUM','-'])
    story += [tbl(rows,[34,292,86,86],pad=4),Spacer(1,8),p('DOCX/MP4/MOV menggunakan byte sintetis; PDF dapat berupa fixture minimal. Pengujian ini bukan validasi codec, pengujian antarmuka, atau audit keamanan.','SmallR'),PageBreak(),p('04 / Kesimpulan dan sumber data','TitleR'),p(verdict(d)),p('Hasil ini hanya menggambarkan percobaan yang tercatat pada CSV. Keberhasilan tes bukan jaminan keamanan terhadap seluruh serangan. Uji file multimedia nyata di macOS dan verifikasi hasil pemulihan sebelum rilis.'),p('Sumber benchmark','HeadR'),p(d['bname'][:180]),p('Waktu sesi: '+b[0]['timestamp_utc'],'SmallR'),p('SHA-256 CSV: '+d['bhash'],'SmallR'),p('Sumber pengujian keamanan','HeadR'),p(d['sname'][:180]),p('Waktu sesi: '+s[0]['timestamp_utc'],'SmallR'),p('SHA-256 CSV: '+d['shash'],'SmallR'),p('Catatan sumber: laporan menyalin hasil dari CSV pilihan pengguna. Hash mengidentifikasi file sumber, bukan tanda tangan atau bukti keaslian hasil. Lingkungan pengujian keamanan tidak tercatat di CSV V5.6, sehingga tidak diasumsikan sama dengan lingkungan benchmark.','SmallR')]
    doc.build(story,onFirstPage=frame,onLaterPages=frame);return buf.getvalue()


def export_pdf(path, data):
    path=Path(path)
    if path.suffix.lower()!='.pdf':raise ValueError('Gunakan ekstensi .pdf.')
    return save_new(path,build_pdf(data))


class ReportWorkspace:
    def __init__(self,app):
        self.app=app;self.data=None; a=app
        w=self.window=tk.Toplevel(a.root);w.title('RSA Multimedia | Report Generator V6.0');w.configure(bg=C['bg']);w.transient(a.root);w.geometry('760x480');w.minsize(650,420)
        body=a.frame(w,C['bg']);body.pack(fill='both',expand=True,padx=20,pady=16)
        a.label(body,'Report generator',24,bold=True).pack(anchor='w');a.label(body,'Laporan PDF dari dua CSV aktual • tanpa file atau kunci rahasia',10,C['muted']).pack(anchor='w',pady=(0,12))
        self.paths={}
        for key,title,name in [('bench','01 / CSV benchmark','benchmark_rsa_v55.csv'),('sec','02 / CSV keamanan','security_tests_v56.csv')]:
            panel=a.frame(body,border=True);panel.pack(fill='x',pady=5)
            a.label(panel,title,11,bold=True).pack(anchor='w',padx=10,pady=(8,2));var=tk.StringVar(value=str(REPORTS/name) if (REPORTS/name).is_file() else 'Belum dipilih');self.paths[key]=var
            a.button(panel,'Pilih CSV',lambda k=key:self.choose(k)).pack(side='right',padx=8,pady=8);a.label(panel,textvariable=var,size=10,color=C['muted'],wraplength=480).pack(side='left',padx=10,pady=8)
        self.status=tk.StringVar(value='Pilih dua CSV, lalu klik Validasi data.');a.label(body,textvariable=self.status,size=11,color=C['teal'],wraplength=590).pack(anchor='w',pady=16)
        buttons=a.frame(body,C['bg']);buttons.pack(fill='x');a.button(buttons,'Validasi data',self.validate,'Primary').pack(side='left',padx=(0,8));self.export_button=a.button(buttons,'Ekspor PDF',self.export,'Primary');self.export_button.pack(side='left');self.export_button.configure(state='disabled')
        a.label(body,'Tidak menimpa laporan yang sudah ada. Data parsial atau gagal tetap dilaporkan apa adanya.',9,C['amber'],wraplength=590).pack(anchor='w',pady=12)
    def choose(self,key):
        path=filedialog.askopenfilename(parent=self.window,initialdir=REPORTS if REPORTS.exists() else BASE,filetypes=[('CSV','*.csv')])
        if path:self.paths[key].set(path);self.data=None;self.export_button.configure(state='disabled');self.status.set('Sumber diubah. Validasi ulang.')
    def validate(self):
        self.data=None;self.export_button.configure(state='disabled')
        try:self.data=load_results(self.paths['bench'].get(),self.paths['sec'].get())
        except Exception as exc:messagebox.showerror('Validasi gagal',str(exc),parent=self.window);return
        self.status.set(f"Benchmark: {self.data['identical']}/{len(self.data['b'])} identik | Security: {self.data['passed']}/{len(EXPECTED)} PASS\n{verdict(self.data)}");self.export_button.configure(state='normal')
    def export(self):
        if self.data is None:return
        REPORTS.mkdir(exist_ok=True)
        path=filedialog.asksaveasfilename(parent=self.window,initialdir=REPORTS,initialfile='laporan_rsa_v6.pdf',defaultextension='.pdf',filetypes=[('PDF','*.pdf')])
        if not path:return
        try:export_pdf(path,self.data);self.status.set('PDF tersimpan: '+Path(path).name);self.app.log('OK','Laporan PDF berhasil dibuat.')
        except Exception as exc:messagebox.showerror('Ekspor gagal',str(exc),parent=self.window)


