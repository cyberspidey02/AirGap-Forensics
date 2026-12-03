"""Persistent encrypted desktop identities and explicitly pinned public keys."""
import os
import sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .core import Identity, ProtocolError, b64, unb64, pack, unpack, fingerprint, require

AAD = b'AGF1 desktop identity storage v1'
MAX_BUNDLE = 4096

def default_state_dir():
    base = os.environ.get('LOCALAPPDATA') if os.name == 'nt' else None
    return Path(base) / 'AirGapForensics-GitHub' if base else Path.home() / '.airgap-forensics-github'

def _label(value):
    require(isinstance(value, str) and 1 <= len(value) <= 80 and value.strip() == value and value.isprintable(), 'invalid identity label (1..80 printable characters)')
    return value

def validate_bundle(bundle):
    require(isinstance(bundle, dict) and set(bundle) == {'label','sign','agree'}, 'invalid public bundle fields')
    _label(bundle['label'])
    fingerprint(bundle)
    return bundle

def _key(password, salt):
    require(isinstance(password, str) and 1 <= len(password) <= 1024, 'invalid passphrase length')
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode('utf-8'))

def _private_bytes(key):
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

def _private(value):
    key = serialization.load_der_private_key(unb64(value), password=None)
    require(isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1), 'invalid private key')
    return key

class IdentityStore:
    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else default_state_dir()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(self.directory / 'identity.sqlite3')
        self.db.execute('CREATE TABLE IF NOT EXISTS identity (slot INTEGER PRIMARY KEY CHECK(slot=1), salt BLOB NOT NULL, nonce BLOB NOT NULL, encrypted BLOB NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS peers (id TEXT PRIMARY KEY, bundle BLOB NOT NULL)')
    def __enter__(self):
        return self
    def __exit__(self, *args):
        self.db.close()
    def create(self, label, password):
        _label(label)
        require(isinstance(password,str) and 12 <= len(password) <= 1024, 'use a passphrase of at least 12 characters')
        require(self.db.execute('SELECT 1 FROM identity WHERE slot=1').fetchone() is None, 'identity already exists; refusing to overwrite')
        identity = Identity.create(label)
        salt, nonce = os.urandom(16), os.urandom(12)
        payload = pack({'label':label, 'sign':b64(_private_bytes(identity.signing)), 'agree':b64(_private_bytes(identity.agreement))})
        ciphertext = AESGCM(_key(password,salt)).encrypt(nonce,payload,AAD)
        try:
            with self.db:
                self.db.execute('INSERT INTO identity VALUES (1,?,?,?)',(salt,nonce,ciphertext))
        except sqlite3.IntegrityError as exc:
            raise ProtocolError('identity already exists; refusing to overwrite') from exc
        return identity
    def unlock(self,password):
        row = self.db.execute('SELECT salt,nonce,encrypted FROM identity WHERE slot=1').fetchone()
        require(row is not None,'identity not initialized')
        salt,nonce,ciphertext=row
        require(len(salt)==16 and len(nonce)==12 and 16 < len(ciphertext) <= 8192, 'invalid identity storage')
        try:
            payload=unpack(AESGCM(_key(password,salt)).decrypt(nonce,ciphertext,AAD))
        except InvalidTag as exc:
            raise ProtocolError('wrong passphrase or damaged identity') from exc
        identity=Identity(_label(payload['label']),_private(payload['sign']),_private(payload['agree']))
        validate_bundle(identity.bundle)
        return identity
    def pin(self,bundle,expected_id,own_identity):
        validate_bundle(bundle)
        peer_id=fingerprint(bundle)
        require(peer_id==expected_id,'fingerprint mismatch; peer not trusted')
        require(peer_id!=own_identity.id,'own identity is already trusted')
        with self.db:
            self.db.execute('INSERT INTO peers VALUES (?,?) ON CONFLICT(id) DO UPDATE SET bundle=excluded.bundle',(peer_id,pack(bundle)))
        return peer_id
    def peers(self):
        result={}
        for peer_id,raw in self.db.execute('SELECT id,bundle FROM peers ORDER BY id'):
            require(len(raw)<=MAX_BUNDLE,'invalid stored bundle size')
            bundle=validate_bundle(unpack(raw))
            require(fingerprint(bundle)==peer_id,'stored peer fingerprint mismatch')
            result[peer_id]=bundle
        return result
    def trust(self,identity):
        return {**self.peers(),identity.id:identity.bundle}
    def remove(self,peer_id):
        with self.db:
            require(self.db.execute('DELETE FROM peers WHERE id=?',(peer_id,)).rowcount==1,'unknown peer')

def read_bundle(path):
    with Path(path).open('rb') as f:
        raw=f.read(MAX_BUNDLE+1)
    require(0<len(raw)<=MAX_BUNDLE,'invalid public bundle size')
    return validate_bundle(unpack(raw))

def write_bundle(path,identity):
    with Path(path).open('xb') as f:
        f.write(pack(identity.bundle)+b'\n')
