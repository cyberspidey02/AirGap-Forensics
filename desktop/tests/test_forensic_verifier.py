import tempfile, unittest
from pathlib import Path
from airgap.core import *
from airgap.receipt_store import ReceiptStore
from airgap.forensic_verifier import *

class ForensicVerifierTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b,self.c=[Identity.create(x) for x in 'ABC']
        self.trust=trust_map(self.a.bundle,self.b.bundle,self.c.bundle)
        self.data=b'Actual evidence test bytes'; self.p=passport(self.a,self.data,'test.txt','CASE')
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'out.sqlite3'
        self.store=ReceiptStore(self.path); self.addCleanup(self.store.close)
        self.pkg=create_transfer(self.a,self.b.bundle,self.data,self.p,[],self.trust)
        self.session=self.store.record(self.pkg,self.p,self.a.id,self.trust)
        self.receiver=EvidenceStore(':memory:'); self.addCleanup(self.receiver.close)
        _,_,self.chain,self.receipt=self.receiver.accept(self.b,self.pkg,self.trust)
    def export(self):
        self.store.accept(pack(self.receipt),self.a.id,self.trust)
        return export_first_hop(self.path,self.session,self.data,self.trust)
    def test_public_only(self):
        result=verify_proof(self.data,self.export(),self.trust)
        self.assertEqual(result['current_custodian'],self.b.id)
        self.assertEqual(result['sha256'],sha(self.data))
    def test_pending_rejected(self):
        with self.assertRaises(ProtocolError): export_first_hop(self.path,self.session,self.data,self.trust)
    def test_modified_data(self):
        with self.assertRaises(ProtocolError): verify_proof(self.data+b'x',self.export(),self.trust)
    def test_untrusted_key(self):
        with self.assertRaises(ProtocolError): verify_proof(self.data,self.export(),trust_map(self.a.bundle))
    def test_forged_receipt(self):
        p=unpack(self.export()); p['chain'][0]['receipt']=sign(self.c,read_signed(self.receipt))
        with self.assertRaises(Exception): verify_proof(self.data,pack(p),self.trust)
    def test_multi_hop_checkpoint(self):
        pkg=create_transfer(self.b,self.c.bundle,self.data,self.p,self.chain,self.trust)
        _,_,chain,_=self.receiver.accept(self.c,pkg,self.trust)
        raw=pack({'format':'AGF1-PROOF-1','passport':self.p,'chain':chain})
        head=handover_id(chain[-1]); r=verify_proof(self.data,raw,self.trust,head)
        self.assertEqual(r['current_custodian'],self.c.id)
        self.assertTrue(r['checkpoint_verified'])
        with self.assertRaises(ProtocolError): verify_proof(self.data,pack({'format':'AGF1-PROOF-1','passport':self.p,'chain':self.chain}),self.trust,head)
    def test_empty_chain_rejected(self):
        with self.assertRaises(ProtocolError): verify_proof(self.data,pack({'format':'AGF1-PROOF-1','passport':self.p,'chain':[]}),self.trust)
