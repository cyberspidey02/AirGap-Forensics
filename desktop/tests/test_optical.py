import tempfile, unittest
from pathlib import Path
from airgap.core import Identity, FrameCollector, open_transfer, trust_map, MAX_FILE, ProtocolError, unb64, unpack
from airgap.optical import prepare, matrix, render_ppm, identity_text

class OpticalTests(unittest.TestCase):
    def setUp(self):
        self.a,self.b=Identity.create('A'),Identity.create('B'); self.trust=trust_map(self.a.bundle,self.b.bundle)
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'sample.txt'; path.write_bytes(b'actual evidence'); pkg,_,seq=prepare(self.a,self.b.bundle,path,'CASE-1',self.trust)
            c=FrameCollector()
            for frame in reversed(seq):c.add(frame);c.add(frame)
            self.assertEqual(c.finish(),pkg);self.assertEqual(open_transfer(self.b,pkg,self.trust)[0],path.read_bytes())
    def test_identity_qr(self):
        prefix,payload=identity_text(self.a.bundle).split('|',1);self.assertEqual(prefix,'AGF1-ID');self.assertEqual(unpack(unb64(payload)),self.a.bundle)
    def test_qr_border_and_integer_scale(self):
        m=matrix('AGF1 test');n=len(m)
        self.assertTrue(all(not bit for row in m[:4] for bit in row));self.assertTrue(all(not bit for row in m for bit in row[:4]));self.assertTrue(any(bit for row in m for bit in row))
        header,raw=render_ppm(m,600).split(b'\n255\n',1);w=n*(600//n);self.assertEqual(header,f'P6\n{w} {w}'.encode());self.assertEqual(len(raw),w*w*3)
    def test_oversize(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'large.bin';path.write_bytes(b'x'*(MAX_FILE+1))
            with self.assertRaises(ProtocolError):prepare(self.a,self.b.bundle,path,'CASE',self.trust)
if __name__=='__main__':unittest.main()
