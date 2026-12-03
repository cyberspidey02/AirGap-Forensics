import tempfile, unittest
from pathlib import Path
from airgap.core import Identity, passport, create_transfer, trust_map, open_transfer, sign, signed_id, now, pack, unpack, handover_id
from airgap.receipt_store import ReceiptStore

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'out.db'; self.store=ReceiptStore(self.path)
        self.a,self.b,self.c=[Identity.create(x) for x in 'ABC']; self.trust=trust_map(self.a.bundle,self.b.bundle,self.c.bundle)
        self.p=passport(self.a,b'example','test.txt','case'); self.package=create_transfer(self.a,self.b.bundle,b'example',self.p,[],self.trust)
        _,_,_,self.offer,self.h=open_transfer(self.b,self.package,self.trust)
        self.payload={'kind':'receipt','session':self.h['session'],'offer':signed_id(self.offer),'recipient':self.b.id,'received_at':now()}
        self.store.record(self.package,self.p,self.a.id,self.trust)
    def tearDown(self):self.store.close();self.tmp.cleanup()
    def accept(self,r):return self.store.accept(pack(r),self.a.id,self.trust)
    def test_valid_and_history(self):
        receipt=sign(self.b,self.payload); result=self.accept(receipt)
        self.assertEqual(result['head'],handover_id({'offer':self.offer,'receipt':receipt})); self.assertTrue(self.store.history()[0][2])
    def test_replay_persistent(self):
        r=sign(self.b,self.payload); self.accept(r); self.store.close(); self.store=ReceiptStore(self.path)
        with self.assertRaises(ValueError):self.accept(r)
    def test_forged_signer(self):
        with self.assertRaises(Exception):self.accept(sign(self.c,self.payload))
        self.assertFalse(self.store.history()[0][2])
    def test_wrong_offer(self):
        with self.assertRaises(ValueError):self.accept(sign(self.b,{**self.payload,'offer':'0'*64}))
    def test_unknown_session(self):
        with self.assertRaises(ValueError):self.accept(sign(self.b,{**self.payload,'session':'0'*32}))
    def test_tampered_payload(self):
        r=sign(self.b,self.payload); r['payload']=sign(self.b,{**self.payload,'received_at':'changed'})['payload']
        with self.assertRaises(Exception):self.accept(r)
    def test_pending_persists(self):
        self.store.close();self.store=ReceiptStore(self.path);self.assertFalse(self.store.history()[0][2]);self.accept(sign(self.b,self.payload))
