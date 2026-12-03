import copy, os, random, tempfile, unittest
from cryptography.exceptions import InvalidSignature, InvalidTag
from airgap.core import *

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = [Identity.create(x) for x in ('Desktop A','Android B','Verifier C')]
        self.trust=trust_map(self.a.bundle,self.b.bundle,self.c.bundle)
        self.data=os.urandom(4096)
        self.p=passport(self.a,self.data,'report.bin','TA2-001')
        self.package=create_transfer(self.a,self.b.bundle,self.data,self.p,[],self.trust)
        self.store=EvidenceStore(':memory:')
    def tearDown(self): self.store.close()
    def accept(self): return self.store.accept(self.b,self.package,self.trust)
    def test_real_round_trip(self):
        data,p,chain,receipt=self.accept()
        self.assertEqual(data,self.data)
        self.assertEqual(verify_evidence(data,p,chain,self.trust)[0],self.b.id)
        self.assertEqual(receipt,self.store.receipt(read_signed(receipt)['session']))
    def test_wrong_recipient(self):
        with self.assertRaises(ProtocolError): open_transfer(self.c,self.package,self.trust)
    def test_ciphertext_tamper(self):
        obj=unpack(self.package); ct=bytearray(unb64(obj['ciphertext'])); ct[0]^=1; obj['ciphertext']=b64(ct)
        with self.assertRaises(ProtocolError): open_transfer(self.b,pack(obj),self.trust)
    def test_gcm_rejects_even_resigned_ciphertext(self):
        obj=unpack(self.package); ct=bytearray(unb64(obj['ciphertext'])); ct[-1]^=1; obj['ciphertext']=b64(ct)
        p=read_signed(obj['offer']); p['ciphertext_sha256']=sha(ct); obj['offer']=sign(self.a,p)
        with self.assertRaises(InvalidTag): open_transfer(self.b,pack(obj),self.trust)
    def test_untrusted_sender(self):
        with self.assertRaises(ProtocolError): open_transfer(self.b,self.package,trust_map(self.b.bundle))
    def test_passport_tamper(self):
        p=read_signed(self.p); p['case_id']='changed'; fake=dict(self.p,payload=b64(pack(p)))
        with self.assertRaises(InvalidSignature): verify_evidence(self.data,fake,[],self.trust)
    def test_file_tamper(self):
        with self.assertRaises(ProtocolError): verify_evidence(self.data+b'x',self.p,[],self.trust)
    def test_replay_persists_across_reopen(self):
        with tempfile.TemporaryDirectory() as td:
            path=os.path.join(td,'evidence.db'); s=EvidenceStore(path); s.accept(self.b,self.package,self.trust); s.close(); s=EvidenceStore(path)
            try:
                with self.assertRaises(ProtocolError): s.accept(self.b,self.package,self.trust)
            finally: s.close()
    def test_multi_hop_and_checkpoint(self):
        data,p,chain,_=self.accept(); new=create_transfer(self.b,self.c.bundle,data,p,chain,self.trust)
        data,p,chain,_=self.store.accept(self.c,new,self.trust)
        owner,head=verify_evidence(data,p,chain,self.trust)
        self.assertEqual(owner,self.c.id)
        with self.assertRaises(ProtocolError): verify_evidence(data,p,chain[1:],self.trust)
        with self.assertRaises(ProtocolError): verify_evidence(data,p,chain[:-1],self.trust,expected_head=head)
    def test_forged_receipt(self):
        data,p,chain,_=self.accept(); fake=copy.deepcopy(chain); fake[0]['receipt']=sign(self.c,read_signed(fake[0]['receipt']))
        with self.assertRaises(InvalidSignature): verify_evidence(data,p,fake,self.trust)
    def test_missing_and_duplicate_frames(self):
        seq=frames(self.package); f=FrameCollector()
        for text in reversed(seq[1:]): f.add(text); f.add(text)
        with self.assertRaises(ProtocolError): f.finish()
        f.add(seq[0]); self.assertEqual(f.finish(),self.package)
    def test_conflicting_frame(self):
        seq=frames(self.package); f=FrameCollector(); f.add(seq[0]); parts=seq[0].split('|'); chunk=bytearray(unb64(parts[-1])); chunk[0]^=1; parts[-1]=b64(chunk)
        with self.assertRaises(ProtocolError): f.add('|'.join(parts))
    def test_corrupt_frame_detected_on_finish(self):
        seq=frames(self.package); f=FrameCollector(); parts=seq[0].split('|'); chunk=bytearray(unb64(parts[-1])); chunk[0]^=1; parts[-1]=b64(chunk)
        for text in ['|'.join(parts)]+seq[1:]: f.add(text)
        with self.assertRaises(ProtocolError): f.finish()
    def test_max_file(self):
        data=os.urandom(MAX_FILE); p=passport(self.a,data,'large.bin','TA2'); pkg=create_transfer(self.a,self.b.bundle,data,p,[],self.trust)
        seq=frames(pkg); self.assertLessEqual(len(seq),MAX_FRAMES); self.assertEqual(open_transfer(self.b,pkg,self.trust)[0],data)
    def test_unsafe_filename(self):
        with self.assertRaises(ProtocolError): passport(self.a,self.data,'../oops','TA2')
    def test_unrelated_transfer_rejected(self):
        seq=frames(self.package); other=frames(create_transfer(self.a,self.b.bundle,self.data,self.p,[],self.trust)); f=FrameCollector(); f.add(seq[0])
        with self.assertRaises(ProtocolError): f.add(other[0])

if __name__=='__main__': unittest.main()
