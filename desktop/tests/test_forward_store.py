import tempfile, unittest
from pathlib import Path
from airgap.core import *
from airgap.forward_store import ForwardStore
from airgap.forward_optical import ForwardCollector, forward_frames
from airgap.forensic_verifier import verify_proof

class ForwardTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b,self.c=[Identity.create(x) for x in 'ABC']; self.trust=trust_map(self.a.bundle,self.b.bundle,self.c.bundle)
        self.data=b'forward test'; self.p=passport(self.a,self.data,'test.txt','CASE'); first=create_transfer(self.a,self.b.bundle,self.data,self.p,[],self.trust)
        store=EvidenceStore(':memory:'); self.addCleanup(store.close); _,_,self.chain,_=store.accept(self.b,first,self.trust)
        self.previous=handover_id(self.chain[-1]); self.pkg=create_transfer(self.b,self.a.bundle,self.data,self.p,self.chain,self.trust)
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup); self.db=Path(temp.name)/'forward.db'; self.s=ForwardStore(self.db); self.addCleanup(self.s.close)
    def test_return_handover(self):
        data,proof,receipt,report=self.s.accept(self.a,self.pkg,self.trust,self.previous)
        self.assertEqual(data,self.data); self.assertEqual(unpack(proof)['passport'],self.p); self.assertEqual(len(report['handovers']),2); self.assertEqual(report['current_custodian'],self.a.id)
        self.assertTrue(verify_proof(data,proof,self.trust,report['custody_head'])['checkpoint_verified'])
    def test_wrong_previous(self):
        with self.assertRaises(ProtocolError): self.s.accept(self.a,self.pkg,self.trust,'a'*64)
    def test_wrong_recipient(self):
        with self.assertRaises(ProtocolError): self.s.accept(self.c,self.pkg,self.trust)
    def test_replay_reopen(self):
        result=self.s.accept(self.a,self.pkg,self.trust); session=result[3]['handovers'][-1]['session']; other=ForwardStore(self.db); self.addCleanup(other.close)
        with self.assertRaises(ProtocolError): other.accept(self.a,self.pkg,self.trust)
        self.assertEqual(result,other.reopen(self.a,session,self.trust))
    def test_optical(self):
        f=forward_frames(self.pkg); c=ForwardCollector()
        for x in reversed(f[1:]): c.add(x); c.add(x)
        self.assertFalse(c.complete); c.add(f[0]); self.assertEqual(c.finish(),self.pkg)
    def test_corruption(self):
        f=forward_frames(self.pkg); c=ForwardCollector(); x=f[0].split('|'); b=bytearray(unb64(x[-1])); b[0]^=1; x[-1]=b64(bytes(b)); c.add('|'.join(x))
        for y in f[1:]: c.add(y)
        with self.assertRaises(ProtocolError): c.finish()
    def test_first_hop_rejected(self):
        p=passport(self.b,self.data,'test.txt','CASE'); pkg=create_transfer(self.b,self.a.bundle,self.data,p,[],self.trust)
        with self.assertRaises(ProtocolError): self.s.accept(self.a,pkg,self.trust)
