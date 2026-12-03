import tempfile, unittest
from pathlib import Path
import cv2
import numpy as np
from airgap.core import Identity, passport, create_transfer, open_transfer, trust_map, sign, signed_id, now, pack, b64
from airgap.receipt_store import ReceiptStore
from airgap.receipt_optical import receipt_frames, ReceiptCollector
from airgap.optical import matrix, render_ppm
from airgap.receipt_camera import decode_qr

class OpticalReceiptTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b=Identity.create('A'),Identity.create('B'); self.trust=trust_map(self.a.bundle,self.b.bundle)
        self.p=passport(self.a,b'example','test.txt','CASE'); self.package=create_transfer(self.a,self.b.bundle,b'example',self.p,[],self.trust)
        _,_,_,offer,h=open_transfer(self.b,self.package,self.trust)
        self.raw=pack(sign(self.b,{'kind':'receipt','session':h['session'],'offer':signed_id(offer),'recipient':self.b.id,'received_at':now()}))
        self.seq=receipt_frames(self.raw)
    def test_real_qr_decode_and_verify(self):
        collector=ReceiptCollector(); detector=cv2.QRCodeDetector()
        for text in reversed(self.seq):
            img=cv2.imdecode(np.frombuffer(render_ppm(matrix(text),500),dtype=np.uint8),cv2.IMREAD_COLOR)
            observed=decode_qr(detector,img); self.assertEqual(text,observed); collector.add(observed); collector.add(observed)
        self.assertEqual(collector.finish(),self.raw)
        with tempfile.TemporaryDirectory() as t:
            store=ReceiptStore(Path(t)/'receipt.db')
            try:
                store.record(self.package,self.p,self.a.id,self.trust); store.accept(collector.finish(),self.a.id,self.trust)
                self.assertTrue(store.history()[0][2])
                with self.assertRaisesRegex(ValueError,'Receipt already recorded'):store.accept(collector.finish(),self.a.id,self.trust)
            finally:store.close()
    def test_missing_then_recover(self):
        c=ReceiptCollector()
        for f in self.seq[1:]:c.add(f)
        with self.assertRaises(ValueError):c.finish()
        c.add(self.seq[0]); self.assertEqual(c.finish(),self.raw)
    def test_mix_reject(self):
        c=ReceiptCollector(); c.add(self.seq[0])
        with self.assertRaises(ValueError):c.add(receipt_frames(b'x'*96)[0])
    def test_conflicting_duplicate(self):
        c=ReceiptCollector(); c.add(self.seq[0]); f=self.seq[0].split('|'); f[-1]=b64(b'x'*96)
        with self.assertRaises(ValueError):c.add('|'.join(f))
    def test_digest_failure(self):
        c=ReceiptCollector(); f=self.seq[0].split('|'); f[-1]=b64(b'x'*96); c.add('|'.join(f))
        for x in self.seq[1:]:c.add(x)
        with self.assertRaises(ValueError):c.finish()
    def test_limit(self):
        with self.assertRaises(ValueError):receipt_frames(b'x'*4097)
        c=ReceiptCollector()
        for x in receipt_frames(b'x'*4096):c.add(x)
        self.assertEqual(c.finish(),b'x'*4096)
    def test_invalid_prefix(self):
        with self.assertRaises(ValueError):ReceiptCollector().add(self.seq[0].replace('AGR1','AGF1',1))
