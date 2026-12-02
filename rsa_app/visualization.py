"""V6.0 module: visualization."""
import math
import tkinter as tk
from tkinter import ttk

from .dashboard import C

MAX_PRIME = 100000


def is_prime(n):
    return n >= 2 and all(n % i for i in range(2, math.isqrt(n) + 1))


def rsa_demo(p, q, e, m):
    if not (3 <= p <= MAX_PRIME and 3 <= q <= MAX_PRIME):
        raise ValueError('p dan q harus antara 3 dan 100000.')
    if p == q or not is_prime(p) or not is_prime(q):
        raise ValueError('p dan q harus bilangan prima berbeda.')
    n, phi = p * q, (p - 1) * (q - 1)
    if not 1 < e < phi or math.gcd(e, phi) != 1:
        raise ValueError('e harus 1 < e < phi(n) dan gcd(e, phi(n)) = 1.')
    if not 0 <= m < n:
        raise ValueError(f'M harus antara 0 dan {n-1}.')
    d = pow(e, -1, phi)
    c = pow(m, e, n)
    recovered = pow(c, d, n)
    return dict(p=p, q=q, e=e, m=m, n=n, phi=phi, d=d, c=c, recovered=recovered)


def demo_steps(r):
    return [
        ('01 / Parameter prima', f"p = {r['p']} dan q = {r['q']}\nKeduanya prima dan berbeda."),
        ('02 / Modulus', f"n = p × q = {r['p']} × {r['q']} = {r['n']}"),
        ('03 / Euler totient', f"phi(n) = (p − 1)(q − 1) = {r['phi']}"),
        ('04 / Pasangan kunci simulasi', f"gcd(e, phi(n)) = gcd({r['e']}, {r['phi']}) = 1\nd = e⁻¹ mod phi(n) = {r['d']}\n(e × d) mod phi(n) = {(r['e'] * r['d']) % r['phi']}\nPublic (n, e) = ({r['n']}, {r['e']})\nPrivate (n, d) = ({r['n']}, {r['d']})"),
        ('05 / Enkripsi RSA textbook', f"C = M^e mod n = {r['m']}^{r['e']} mod {r['n']} = {r['c']}"),
        ('06 / Dekripsi RSA textbook', f"M' = C^d mod n = {r['c']}^{r['d']} mod {r['n']} = {r['recovered']}\nHasil: {'IDENTIK' if r['m'] == r['recovered'] else 'BERBEDA'}"),
    ]


HYBRID = {
    'Enkripsi': [
        ('01 / Input', 'Baca byte file asli (maks. 10 MiB). Validasi nama dan ekstensi.'),
        ('02 / Kunci sesi', 'Buat kunci AES acak 256-bit dan nonce acak 96-bit untuk setiap enkripsi.'),
        ('03 / RSA-OAEP', 'Public key RSA-3072 membungkus kunci AES dengan OAEP SHA-256 dan MGF1 SHA-256. Hasil 384 byte.'),
        ('04 / Header', 'Gabungkan magic RSAFILE1 (8 byte), kunci AES terbungkus (384 byte), dan nonce (12 byte). Header 404 byte menjadi AAD.'),
        ('05 / AES-GCM', 'Enkripsi payload: panjang nama (2 byte), nama UTF-8, dan byte asli. Header diautentikasi sebagai AAD; tag GCM 16 byte.'),
        ('06 / Simpan', 'Simpan header + ciphertext + tag ke .rsa. File asli tidak dihapus. Nama asli berada dalam payload terenkripsi.'),
    ],
    'Dekripsi': [
        ('01 / Input', 'Baca file .rsa dan periksa magic serta batas ukuran. Header belum tepercaya sebelum autentikasi.'),
        ('02 / Private key', 'Muat private key RSA-3072 menggunakan password pemilik. RSA-OAEP membuka kunci AES terbungkus.'),
        ('03 / Autentikasi AES-GCM', 'Gunakan kunci AES, nonce, header AAD, ciphertext, dan tag. Jika tag gagal, tolak hasil.'),
        ('04 / Pemulihan', 'Setelah autentikasi berhasil, baca panjang nama, nama asli, dan byte file. Validasi nama serta ukuran.'),
        ('05 / Simpan dan verifikasi', 'Simpan tanpa menimpa file lama. Jika file asli tersedia, bandingkan SHA-256 dan seluruh byte. Tanpa pembanding, hanya nyatakan autentikasi GCM berhasil.'),
    ],
}


class VisualizationWorkspace:
    def __init__(self, app):
        self.app = a = app
        w = self.window = tk.Toplevel(a.root)
        w.title('RSA Multimedia | Cryptography Visualization V6.0')
        w.configure(bg=C['bg']); w.transient(a.root)
        w.geometry(f'{min(1080,w.winfo_screenwidth()-70)}x{min(740,w.winfo_screenheight()-90)}')
        w.minsize(740, 520)
        body = a.frame(w, C['bg']); body.pack(fill='both', expand=True, padx=18, pady=12)
        head = a.frame(body,C['bg']); head.pack(fill='x',pady=(0,8))
        a.button(head,'Tutup',w.destroy).pack(side='right')
        a.label(head,'Cryptography visualization',24,bold=True).pack(anchor='w')
        a.label(head,'RSA textbook untuk belajar • RSA-OAEP + AES-GCM untuk file nyata',10,C['muted']).pack(anchor='w')
        style = a.style
        style.configure('Edu.TNotebook',background=C['bg'],borderwidth=0)
        style.configure('Edu.TNotebook.Tab',background=C['panel'],foreground=C['text'],padding=(14,8),font=('Helvetica',11,'bold'))
        style.map('Edu.TNotebook.Tab',background=[('selected',C['blue'])],foreground=[('selected','#FFFFFF')])
        tabs=ttk.Notebook(body,style='Edu.TNotebook'); tabs.pack(fill='both',expand=True)
        self.math_tab=a.frame(tabs,C['bg']); self.hybrid_tab=a.frame(tabs,C['bg'])
        tabs.add(self.math_tab,text='01  Simulasi matematika RSA'); tabs.add(self.hybrid_tab,text='02  Alur hybrid RSA + AES')
        self.build_math(); self.build_hybrid(); self.calculate()

    def text_panel(self,parent):
        frame=self.app.frame(parent,border=True); frame.pack(fill='both',expand=True,pady=(8,0))
        txt=tk.Text(frame,bg=C['log'],fg=C['text'],font=('Menlo',11),wrap='word',relief='flat',padx=12,pady=10,height=10)
        sb=ttk.Scrollbar(frame,orient='vertical',command=txt.yview); txt.configure(yscrollcommand=sb.set)
        sb.pack(side='right',fill='y'); txt.pack(side='left',fill='both',expand=True)
        txt.tag_configure('heading',foreground=C['teal'],font=('Helvetica',12,'bold'),spacing1=8,spacing3=4)
        txt.configure(state='disabled'); return txt

    def build_math(self):
        a=self.app; tab=self.math_tab
        a.label(tab,'EDUKASI SAJA — RSA tanpa OAEP tidak aman untuk data nyata.',11,C['amber'],True).pack(anchor='w',pady=(10,6))
        row=a.frame(tab,border=True); row.pack(fill='x')
        self.fields={}
        for i,(key,label,value) in enumerate([('p','Prima p','61'),('q','Prima q','53'),('e','Eksponen e','17'),('m','Pesan angka M','65')]):
            row.columnconfigure(i,weight=1,uniform='field'); cell=a.frame(row); cell.grid(row=0,column=i,sticky='ew',padx=8,pady=8)
            a.label(cell,label,10,C['muted'],True).pack(anchor='w')
            var=tk.StringVar(value=value); self.fields[key]=var
            tk.Entry(cell,textvariable=var,bg=C['log'],fg=C['text'],insertbackground=C['text'],relief='flat',font=('Menlo',13),width=10).pack(fill='x',ipady=5,pady=(4,0))
            var.trace_add('write',self.invalidate)
        controls=a.frame(tab,C['bg']); controls.pack(fill='x',pady=(8,0))
        a.button(controls,'Hitung RSA',self.calculate,'Primary').pack(side='left',padx=(0,5))
        self.next_button=a.button(controls,'Langkah berikutnya',self.next_step); self.next_button.pack(side='left',padx=5)
        self.all_button=a.button(controls,'Tampilkan semua',self.show_all); self.all_button.pack(side='left',padx=5)
        a.button(controls,'Reset contoh',self.reset).pack(side='right')
        self.math_status=tk.StringVar(value=''); a.label(tab,textvariable=self.math_status,size=10,color=C['amber'],wraplength=900).pack(anchor='w',pady=(6,0))
        self.math_output=self.text_panel(tab); self.steps=[]; self.visible=0

    def invalidate(self,*_):
        if not hasattr(self,'math_output'):return
        self.steps=[]; self.visible=0; self.render_math(); self.math_status.set('Parameter berubah. Klik Hitung RSA.')

    def calculate(self):
        try:
            values=[]
            for k in ('p','q','e','m'):
                s=self.fields[k].get().strip()
                if not s.isascii() or not s.isdecimal() or len(s)>12:raise ValueError('Masukkan bilangan bulat nonnegatif (maks. 12 digit).')
                values.append(int(s))
            self.steps=demo_steps(rsa_demo(*values)); self.visible=1; self.render_math(); self.math_status.set('Parameter valid. Ikuti langkah atau tampilkan semua.')
        except ValueError as exc:
            self.steps=[]; self.visible=0; self.render_math(); self.math_status.set(str(exc))

    def render_math(self):
        self.render(self.math_output,self.steps[:self.visible]); enabled=bool(self.steps) and self.visible<len(self.steps)
        for b in (self.next_button,self.all_button):b.configure(state='normal' if enabled else 'disabled')

    def next_step(self):
        self.visible=min(len(self.steps),self.visible+1); self.render_math()

    def show_all(self):
        self.visible=len(self.steps); self.render_math()

    def reset(self):
        for key,value in zip(('p','q','e','m'),('61','53','17','65')):self.fields[key].set(value)
        self.calculate()

    @staticmethod
    def render(widget,steps):
        widget.configure(state='normal'); widget.delete('1.0','end')
        for title,detail in steps:widget.insert('end',title+'\n','heading'); widget.insert('end',detail+'\n\n')
        widget.configure(state='disabled'); widget.see('1.0')

    def build_hybrid(self):
        a=self.app; tab=self.hybrid_tab
        a.label(tab,'Diagram berdasarkan backend rsa_app/crypto.py (format RSAFILE1).',11,C['muted']).pack(anchor='w',pady=(12,4))
        row=a.frame(tab,C['bg']); row.pack(fill='x',pady=4)
        for mode in HYBRID:a.button(row,'Alur '+mode.lower(),lambda m=mode:self.show_hybrid(m),'Primary').pack(side='left',padx=(0,6))
        self.hybrid_status=tk.StringVar(value=''); a.label(tab,textvariable=self.hybrid_status,size=11,color=C['teal'],bold=True).pack(anchor='w',pady=4)
        self.hybrid_output=self.text_panel(tab)
        a.label(tab,'Diagram konseptual, bukan live trace. Tidak menampilkan kunci AES, private key asli, atau plaintext pengguna.',10,C['amber'],wraplength=900).pack(anchor='w',pady=(6,0))
        self.show_hybrid('Enkripsi')

    def show_hybrid(self,mode):
        self.hybrid_status.set(mode.upper()+'  /  RSA-3072 + AES-256-GCM'); self.render(self.hybrid_output,HYBRID[mode])


