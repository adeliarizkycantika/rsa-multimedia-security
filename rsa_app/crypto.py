"""Local educational hybrid encryption. V4 format RSAFILE1; reads legacy RSAPDF01."""
import os
import struct
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_FILE_SIZE = 10 * 1024 * 1024
RSA_KEY_SIZE = 3072
MAGIC = b'RSAFILE1'
LEGACY = b'RSAPDF01'
KEY_SIZE = RSA_KEY_SIZE // 8
HEADER_SIZE = 8 + KEY_SIZE + 12
MAX_NAME = 1024
GROUPS = {
    'Teks': ('.txt', '.csv', '.json'),
    'Gambar': ('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'),
    'Audio': ('.mp3', '.wav', '.m4a', '.aac', '.flac', '.ogg'),
    'Dokumen': ('.pdf', '.docx'),
    'Video': ('.mp4', '.mov'),
}
ALLOWED = {ext for group in GROUPS.values() for ext in group}
FILE_TYPES = [('Semua media didukung', tuple('*'+e for e in sorted(ALLOWED)))] + [(name, tuple('*'+e for e in exts)) for name, exts in GROUPS.items()] + [('Semua file', '*')]


def rsa_padding():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def read_limited(path, limit):
    with Path(path).open('rb') as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Ukuran file melebihi batas yang diizinkan.')
    return data


def save_new(path, data):
    """Exclusive create; never overwrite. Private permissions on POSIX."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def generate_keys(folder, password):
    if len(password) < 8:
        raise ValueError('Password minimal 8 karakter; gunakan passphrase panjang dan unik.')
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    pub, priv = folder/'public_key.pem', folder/'private_key.pem'
    if pub.exists() or priv.exists():
        raise FileExistsError('Kunci sudah ada. Pilih folder baru.')
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(password.encode('utf-8')))
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    save_new(priv, private)
    try:
        save_new(pub, public)
    except BaseException:
        priv.unlink(missing_ok=True)
        raise
    return pub, priv


def validate_name(name):
    if not name or name in ('.', '..') or name.startswith('.') or name.endswith((' ', '.')):
        raise ValueError('Nama file tidak valid.')
    if any(c in name for c in '/\\:*?"<>|') or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError('Nama file mengandung karakter yang tidak didukung.')
    if Path(name).suffix.lower() not in ALLOWED:
        raise ValueError('Ekstensi file tidak didukung.')
    encoded = name.encode('utf-8')
    if len(encoded) > MAX_NAME:
        raise ValueError('Nama file terlalu panjang.')
    return encoded


def encrypt_data(data, name, public_key_file, output_file):
    """Encrypt original filename and raw bytes together; authenticate fixed header."""
    encoded_name = validate_name(name)
    if not 0 < len(data) <= MAX_FILE_SIZE:
        raise ValueError('Data kosong atau melebihi 10 MiB.')
    if Path(output_file).suffix.lower() != '.rsa':
        raise ValueError('Output harus .rsa.')
    public = serialization.load_pem_public_key(read_limited(public_key_file, 65536))
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size != RSA_KEY_SIZE:
        raise ValueError('Gunakan public key RSA 3072-bit.')
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    wrapped = public.encrypt(aes_key, rsa_padding())
    header = MAGIC + wrapped + nonce
    payload = struct.pack('>H', len(encoded_name)) + encoded_name + data
    return save_new(output_file, header + AESGCM(aes_key).encrypt(nonce, payload, header))


def encrypt_file(input_file, public_key_file, output_file):
    source = Path(input_file)
    validate_name(source.name)
    return encrypt_data(read_limited(source, MAX_FILE_SIZE), source.name, public_key_file, output_file)


def encrypt_text(text, public_key_file, output_file):
    return encrypt_data(text.encode('utf-8'), 'pesan.txt', public_key_file, output_file)


def decrypt_data(input_file, private_key_file, password):
    """Authenticate first, then return (safe original filename, raw bytes). No disk write."""
    source = Path(input_file)
    if source.suffix.lower() != '.rsa':
        raise ValueError('Input harus .rsa.')
    blob = read_limited(source, HEADER_SIZE + 16 + 2 + MAX_NAME + MAX_FILE_SIZE)
    if len(blob) < HEADER_SIZE + 16 or blob[:8] not in (MAGIC, LEGACY):
        raise ValueError('Format RSA tidak dikenal atau file tidak lengkap.')
    private = serialization.load_pem_private_key(read_limited(private_key_file, 65536), password=password.encode('utf-8'))
    if not isinstance(private, rsa.RSAPrivateKey) or private.key_size != RSA_KEY_SIZE:
        raise ValueError('Gunakan private key RSA 3072-bit.')
    header = blob[:HEADER_SIZE]
    aes_key = private.decrypt(header[8:8+KEY_SIZE], rsa_padding())
    if len(aes_key) != 32:
        raise ValueError('Kunci AES tidak valid.')
    payload = AESGCM(aes_key).decrypt(header[-12:], blob[HEADER_SIZE:], header)
    if header[:8] == LEGACY:
        if not payload.startswith(b'%PDF-'):
            raise ValueError('Data PDF versi lama tidak valid.')
        stem = source.name
        while stem.lower().endswith('.rsa'):
            stem = stem[:-4]
        name, data = (stem.strip(' .') or 'dokumen') + '.pdf', payload
    else:
        if len(payload) < 2:
            raise ValueError('Metadata tidak lengkap.')
        count = struct.unpack('>H', payload[:2])[0]
        if not 0 < count <= MAX_NAME or len(payload) < 2 + count:
            raise ValueError('Panjang metadata tidak valid.')
        name = payload[2:2+count].decode('utf-8')
        data = payload[2+count:]
    validate_name(name)
    if not 0 < len(data) <= MAX_FILE_SIZE:
        raise ValueError('Ukuran hasil tidak valid.')
    return name, data


def save_restored(output_file, original_name, data):
    """Use an explicitly chosen destination, not a path from encrypted metadata."""
    validate_name(original_name)
    if Path(output_file).suffix.lower() != Path(original_name).suffix.lower():
        raise ValueError('Ekstensi hasil harus sama dengan format asli.')
    return save_new(output_file, data)
