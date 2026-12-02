"""Run via rsa_app.security.MediaTests. Uses only temporary files and keys."""
import io
import os
import struct
import tempfile
import unittest
import wave
import zlib
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import crypto as c


def png_sample():
    def chunk(kind, data):
        return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data)&0xffffffff)
    width, height = 160, 100
    pixels = b''.join(b'\0'+bytes([30,100+y,180])*width for y in range(height))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(pixels))+chunk(b'IEND',b'')


def wav_sample():
    import math
    f=io.BytesIO()
    with wave.open(f,'wb') as w:
        w.setparams((1,2,8000,0,'NONE','not compressed'))
        w.writeframes(b''.join(struct.pack('<h',int(4000*math.sin(2*math.pi*440*i/8000))) for i in range(8000)))
    return f.getvalue()


class MediaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.temp.name)
        cls.password='test-only-long-passphrase'
        cls.pub,cls.priv=c.generate_keys(cls.root/'keys',cls.password)
        cls.other_pub,cls.other_priv=c.generate_keys(cls.root/'other',cls.password)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def roundtrip(self,name,data):
        original=self.root/name; original.write_bytes(data)
        encrypted=self.root/(name+'.rsa')
        c.encrypt_file(original,self.pub,encrypted)
        restored_name,restored=c.decrypt_data(encrypted,self.priv,self.password)
        self.assertEqual(restored_name,name)
        self.assertEqual(restored,data)
        output=self.root/('restored_'+name)
        c.save_restored(output,restored_name,restored)
        self.assertEqual(output.read_bytes(),original.read_bytes())
        return encrypted

    def test_text_file(self): self.roundtrip('teks.txt','Halo, kriptografi! é 🔐\n'.encode())
    def test_png(self): self.roundtrip('gambar.png',png_sample())
    def test_wav(self): self.roundtrip('audio.wav',wav_sample())
    def test_direct_text(self):
        p=self.root/'direct.rsa'; text='Pesan rahasia\nBaris kedua 🔐'
        c.encrypt_text(text,self.pub,p)
        self.assertEqual(c.decrypt_data(p,self.priv,self.password),('pesan.txt',text.encode()))
    def test_pdf(self):
        # Use an actual PDF if supplied beside the test; fallback tests binary recovery only.
        sample=Path(__file__).with_name('contoh.pdf')
        self.roundtrip('doc.pdf',sample.read_bytes() if sample.is_file() else b'%PDF-1.4\n%%EOF\n')
    def test_boundary_exact(self): self.roundtrip('boundary.txt',b'A'*c.MAX_FILE_SIZE)
    def test_over_limit(self):
        p=self.root/'over.txt'; p.write_bytes(b'A'*(c.MAX_FILE_SIZE+1))
        dest=self.root/'over.rsa'
        with self.assertRaises(ValueError): c.encrypt_file(p,self.pub,dest)
        self.assertFalse(dest.exists())
    def test_wrong_password(self):
        p=self.root/'pw.rsa'; c.encrypt_text('test',self.pub,p)
        with self.assertRaises(ValueError): c.decrypt_data(p,self.priv,'wrong')
    def test_wrong_key(self):
        p=self.root/'key.rsa'; c.encrypt_text('test',self.pub,p)
        with self.assertRaises(ValueError): c.decrypt_data(p,self.other_priv,self.password)
    def test_tamper(self):
        p=self.root/'tamper.rsa'; c.encrypt_text('test',self.pub,p)
        data=bytearray(p.read_bytes()); data[-1]^=1; p.write_bytes(data)
        with self.assertRaises(InvalidTag): c.decrypt_data(p,self.priv,self.password)
    def test_randomness(self):
        a,b=self.root/'rnd1.rsa',self.root/'rnd2.rsa'
        for p in (a,b): c.encrypt_text('same',self.pub,p)
        self.assertNotEqual(a.read_bytes(),b.read_bytes())
    def test_no_overwrite(self):
        p=self.root/'existing.rsa'; p.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): c.encrypt_text('test',self.pub,p)
        self.assertEqual(p.read_bytes(),b'keep')
    def test_legacy(self):
        sample=Path(__file__).with_name('contoh.pdf')
        raw=sample.read_bytes() if sample.is_file() else b'%PDF-1.4\n%%EOF\n'
        public=serialization.load_pem_public_key(self.pub.read_bytes())
        key=AESGCM.generate_key(bit_length=256); nonce=os.urandom(12)
        header=c.LEGACY+public.encrypt(key,c.rsa_padding())+nonce
        p=self.root/'lama.rsa.rsa'; p.write_bytes(header+AESGCM(key).encrypt(nonce,raw,header))
        self.assertEqual(c.decrypt_data(p,self.priv,self.password),('lama.pdf',raw))
    def test_unsupported(self):
        p=self.root/'bad.exe'; p.write_bytes(b'test')
        with self.assertRaises(ValueError): c.encrypt_file(p,self.pub,self.root/'bad.rsa')
    def test_unsafe_name(self):
        with self.assertRaises(ValueError): c.encrypt_data(b'test','../secret.txt',self.pub,self.root/'unsafe.rsa')
    def test_empty(self):
        with self.assertRaises(ValueError): c.encrypt_text('',self.pub,self.root/'empty.rsa')

if __name__=='__main__': unittest.main(verbosity=2)
