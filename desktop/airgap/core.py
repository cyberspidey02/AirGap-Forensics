"""AGF1 reference engine. No GUI, network, or external API dependencies."""
import base64, binascii, hashlib, json, os, re, sqlite3, uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_FILE = 128 * 1024
MAX_PACKAGE = 512 * 1024
MAX_CHAIN = 32
CHUNK = 480
MAX_FRAMES = (MAX_PACKAGE + CHUNK - 1) // CHUNK
ZERO = '0' * 64
P256_ORDER = int('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',16)

class ProtocolError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise ProtocolError(message)

def pack(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')

def unpack(raw):
    def pairs(items):
        obj = {}
        for k, v in items:
            require(k not in obj, 'duplicate JSON key')
            obj[k] = v
        return obj
    return json.loads(raw, object_pairs_hook=pairs)

def b64(raw):
    return base64.b64encode(raw).decode('ascii')

def unb64(value):
    return base64.b64decode(value, validate=True)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

def public(value):
    key = serialization.load_der_public_key(unb64(value))
    require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), 'expected P-256 public key')
    return key

def fingerprint(bundle):
    sign, agree = der(public(bundle['sign'])), der(public(bundle['agree']))
    require(sign != agree, 'signing and agreement keys must be distinct')
    return sha(b'AGF1 identity\0' + sign + agree)

@dataclass
class Identity:
    label: str
    signing: ec.EllipticCurvePrivateKey
    agreement: ec.EllipticCurvePrivateKey
    @classmethod
    def create(cls, label):
        return cls(label, ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))
    @property
    def bundle(self):
        return {'label': self.label, 'sign': b64(der(self.signing.public_key())), 'agree': b64(der(self.agreement.public_key()))}
    @property
    def id(self):
        return fingerprint(self.bundle)

def trust_map(*bundles):
    # Only pass bundles whose fingerprints have been verified out of band.
    return {fingerprint(bundle): bundle for bundle in bundles}

def trusted(trust, identity):
    require(identity in trust and fingerprint(trust[identity]) == identity, 'untrusted identity')
    return trust[identity]

def sign(identity, payload):
    raw = pack(payload)
    signature = identity.signing.sign(b'AGF1 signed\0' + raw, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    signature = utils.encode_dss_signature(r, min(s, P256_ORDER-s))
    return {'payload': b64(raw), 'signature': b64(signature)}

def read_signed(record):
    require(set(record) == {'payload', 'signature'}, 'invalid signed record')
    return unpack(unb64(record['payload']))

def verify(record, signer, trust):
    key = public(trusted(trust, signer)['sign'])
    raw = unb64(record['payload'])
    signature = unb64(record['signature'])
    r, s = utils.decode_dss_signature(signature)
    require(0 < r < P256_ORDER and 0 < s <= P256_ORDER//2, 'noncanonical ECDSA signature')
    key.verify(signature, b'AGF1 signed\0' + raw, ec.ECDSA(hashes.SHA256()))
    return read_signed(record)

def signed_id(record):
    # Both base64 values are validated elsewhere. Hash exact signed bytes and DER signature.
    return sha(b'AGF1 record\0' + unb64(record['payload']) + b'\0' + unb64(record['signature']))

def handover_id(pair):
    return sha(b'AGF1 handover\0' + bytes.fromhex(signed_id(pair['offer'])) + bytes.fromhex(signed_id(pair['receipt'])))

def safe_name(name):
    require(isinstance(name, str) and 0 < len(name) <= 120 and name not in ('.', '..') and not any(c in name for c in '/\\:\x00') and all(ord(c)>=32 for c in name), 'unsafe evidence filename')
    return name

def passport(owner, data, filename, case_id):
    require(0 < len(data) <= MAX_FILE, 'file must be 1..131072 bytes')
    require(isinstance(case_id, str) and 0 < len(case_id) <= 120, 'invalid case ID')
    return sign(owner, {'kind':'passport','version':1,'evidence_id':uuid.uuid4().hex,'case_id':case_id,'filename':safe_name(filename),'size':len(data),'sha256':sha(data),'origin':owner.id,'created_at':now()})

def offer_header(offer, trust):
    p = read_signed(offer)
    require(p.get('kind') == 'offer', 'not an offer')
    raw = unb64(p['header']); h = unpack(raw)
    verify(offer, h['sender'], trust)
    require(h.get('version') == 1 and re.fullmatch('[0-9a-f]{32}', h['session']) is not None, 'invalid session')
    require(h['sender'] != h['recipient'], 'sender and recipient must differ')
    trusted(trust, h['recipient']); public(h['ephemeral'])
    require(len(unb64(h['nonce'])) == 12, 'invalid nonce')
    for field in ('passport','previous'):
        require(re.fullmatch('[0-9a-f]{64}', h[field]) is not None, 'invalid digest')
    require(re.fullmatch('[0-9a-f]{64}', p['ciphertext_sha256']) is not None, 'invalid ciphertext digest')
    return h, raw, p

def verify_evidence(data, evidence, chain, trust, expected_head=None):
    p = read_signed(evidence)
    verify(evidence, p['origin'], trust)
    require(p.get('kind')=='passport' and p.get('version')==1, 'invalid passport')
    safe_name(p['filename'])
    require(0 < len(data) <= MAX_FILE and p['size']==len(data) and p['sha256']==sha(data), 'evidence content mismatch')
    require(isinstance(chain, list) and len(chain)<=MAX_CHAIN, 'invalid custody chain length')
    current, previous, seen = p['origin'], ZERO, set()
    for pair in chain:
        h, _, _ = offer_header(pair['offer'], trust)
        require(h['sender']==current and h['previous']==previous and h['passport']==signed_id(evidence), 'custody continuity failure')
        require(h['session'] not in seen, 'duplicate session in chain')
        r = verify(pair['receipt'], h['recipient'], trust)
        require(r.get('kind')=='receipt' and r['offer']==signed_id(pair['offer']) and r['recipient']==h['recipient'] and r['session']==h['session'], 'receipt mismatch')
        seen.add(h['session']); current, previous = h['recipient'], handover_id(pair)
    if expected_head is not None:
        require(previous==expected_head, 'custody checkpoint mismatch')
    return current, previous

def derive(private, peer, session):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(session), info=b'AGF1 transfer key').derive(private.exchange(ec.ECDH(), peer))

def create_transfer(sender, recipient, data, evidence, chain, trust):
    recipient_id = fingerprint(recipient); trusted(trust, recipient_id)
    owner, previous = verify_evidence(data, evidence, chain, trust)
    require(owner==sender.id and sender.id!=recipient_id and len(chain)<MAX_CHAIN, 'sender is not eligible current custodian')
    ephemeral = ec.generate_private_key(ec.SECP256R1()); session = uuid.uuid4().hex; nonce = os.urandom(12)
    header = {'version':1,'session':session,'sender':sender.id,'recipient':recipient_id,'passport':signed_id(evidence),'previous':previous,'ephemeral':b64(der(ephemeral.public_key())),'nonce':b64(nonce),'created_at':now()}
    raw = pack(header)
    key = derive(ephemeral, public(recipient['agree']), session)
    plaintext = pack({'file':b64(data),'passport':evidence,'chain':chain})
    ct = AESGCM(key).encrypt(nonce, plaintext, raw)
    offer = sign(sender, {'kind':'offer','header':b64(raw),'ciphertext_sha256':sha(ct)})
    package = pack({'offer':offer,'ciphertext':b64(ct)})
    require(len(package)<=MAX_PACKAGE,'transfer exceeds package limit')
    return package

def open_transfer(recipient, package, trust):
    require(0 < len(package)<=MAX_PACKAGE, 'invalid package size')
    outer = unpack(package); offer = outer['offer']; h, raw, p = offer_header(offer, trust)
    require(h['recipient']==recipient.id, 'transfer addressed to another recipient')
    ct = unb64(outer['ciphertext']); require(sha(ct)==p['ciphertext_sha256'],'ciphertext digest mismatch')
    key = derive(recipient.agreement, public(h['ephemeral']), h['session'])
    inner = unpack(AESGCM(key).decrypt(unb64(h['nonce']),ct,raw))
    data = unb64(inner['file']); evidence, chain = inner['passport'], inner['chain']
    current, previous = verify_evidence(data,evidence,chain,trust)
    require(current==h['sender'] and previous==h['previous'] and signed_id(evidence)==h['passport'] and len(chain)<MAX_CHAIN,'offer does not match verified custody')
    require(all(offer_header(pair['offer'],trust)[0]['session']!=h['session'] for pair in chain), 'session already in chain')
    return data, evidence, chain, offer, h

class EvidenceStore:
    """Atomic storage of verified evidence and receipt. Database is local, not tamper-proof."""
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS received(session TEXT PRIMARY KEY, data BLOB NOT NULL, passport BLOB NOT NULL, chain BLOB NOT NULL)')
    def close(self):
        self.db.close()
    def accept(self, recipient, package, trust):
        data,evidence,chain,offer,h=open_transfer(recipient,package,trust)
        receipt=sign(recipient,{'kind':'receipt','session':h['session'],'offer':signed_id(offer),'recipient':recipient.id,'received_at':now()})
        complete=chain+[{'offer':offer,'receipt':receipt}]
        verify_evidence(data,evidence,complete,trust)
        try:
            with self.db:
                self.db.execute('INSERT INTO received VALUES (?,?,?,?)',(h['session'],data,pack(evidence),pack(complete)))
        except sqlite3.IntegrityError as exc:
            raise ProtocolError('session already accepted (replay)') from exc
        return data,evidence,complete,receipt
    def receipt(self,session):
        row=self.db.execute('SELECT chain FROM received WHERE session=?',(session,)).fetchone()
        require(row is not None,'unknown receipt session')
        return unpack(row[0])[-1]['receipt']

def frames(package):
    require(0<len(package)<=MAX_PACKAGE,'invalid package size')
    tag=sha(package); chunks=[package[i:i+CHUNK] for i in range(0,len(package),CHUNK)]
    return [f'AGF1|{tag}|{i}|{len(chunks)}|{b64(chunk)}' for i,chunk in enumerate(chunks)]

class FrameCollector:
    def __init__(self):
        self.tag=None; self.total=None; self.parts={}
    def add(self,text):
        require(isinstance(text,str) and len(text)<=740,'frame too large')
        fields=text.split('|'); require(len(fields)==5 and fields[0]=='AGF1','not an AGF1 frame')
        _,tag,i,n,encoded=fields
        require(re.fullmatch('[0-9a-f]{64}',tag) is not None and i.isascii() and i.isdecimal() and n.isascii() and n.isdecimal(),'invalid frame header')
        i,n=int(i),int(n); require(1<=n<=MAX_FRAMES and 0<=i<n,'invalid frame index')
        chunk=unb64(encoded); require(0<len(chunk)<=CHUNK and (i==n-1 or len(chunk)==CHUNK),'invalid chunk size')
        if self.tag is None: self.tag,self.total=tag,n
        require((tag,n)==(self.tag,self.total),'different transfer')
        if i in self.parts: require(self.parts[i]==chunk,'conflicting duplicate frame')
        else: self.parts[i]=chunk
        return len(self.parts),self.total
    def finish(self):
        require(self.total is not None and len(self.parts)==self.total,'transfer incomplete')
        package=b''.join(self.parts[i] for i in range(self.total))
        require(len(package)<=MAX_PACKAGE and sha(package)==self.tag,'reconstructed package digest mismatch')
        return package
