import tempfile
import unittest
from pathlib import Path
from airgap.core import Identity, ProtocolError, passport, create_transfer, EvidenceStore, verify_evidence
from airgap.identity_store import IdentityStore, read_bundle, write_bundle

PW='test passphrase only 123'
class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
    def test_persistence(self):
        with IdentityStore(self.path) as s:
            identity=s.create('Desktop',PW)
        with IdentityStore(self.path) as s:
            self.assertEqual(s.unlock(PW).bundle,identity.bundle)
    def test_wrong_password(self):
        with IdentityStore(self.path) as s:
            s.create('Desktop',PW)
            with self.assertRaisesRegex(ProtocolError,'wrong passphrase'):
                s.unlock('incorrect')
    def test_ciphertext_tamper(self):
        with IdentityStore(self.path) as s:
            s.create('Desktop',PW)
            ct=s.db.execute('SELECT encrypted FROM identity').fetchone()[0]
            with s.db:
                s.db.execute('UPDATE identity SET encrypted=?',(bytes([ct[0]^1])+ct[1:],))
            with self.assertRaises(ProtocolError): s.unlock(PW)
    def test_no_overwrite(self):
        with IdentityStore(self.path) as s:
            identity=s.create('Desktop',PW)
            with self.assertRaises(ProtocolError): s.create('Other',PW)
            self.assertEqual(s.unlock(PW).id,identity.id)
    def test_short_password(self):
        with IdentityStore(self.path) as s:
            with self.assertRaises(ProtocolError): s.create('Desktop','short')
    def test_export_public_only(self):
        path=self.path/'public.json'
        with IdentityStore(self.path) as s:
            identity=s.create('Desktop',PW)
            write_bundle(path,identity)
            self.assertEqual(read_bundle(path),identity.bundle)
            with self.assertRaises(FileExistsError): write_bundle(path,identity)
    def test_pin_and_remove(self):
        peer=Identity.create('Peer')
        with IdentityStore(self.path) as s:
            own=s.create('Desktop',PW)
            with self.assertRaises(ProtocolError): s.pin(peer.bundle,'0'*64,own)
            self.assertEqual(s.peers(),{})
            s.pin(peer.bundle,peer.id,own)
        with IdentityStore(self.path) as s:
            own=s.unlock(PW)
            self.assertIn(peer.id,s.trust(own))
            s.remove(peer.id)
            self.assertNotIn(peer.id,s.trust(own))
    def test_transfer_after_restart(self):
        a,b=self.path/'a',self.path/'b'
        with IdentityStore(a) as s: sender=s.create('Desktop',PW)
        with IdentityStore(b) as s: receiver=s.create('Phone test identity',PW)
        with IdentityStore(a) as s:
            sender=s.unlock(PW); s.pin(receiver.bundle,receiver.id,sender)
            data=b'real persistent identity transfer'
            evidence=passport(sender,data,'sample.txt','CASE-TEST')
            package=create_transfer(sender,receiver.bundle,data,evidence,[],s.trust(sender))
        with IdentityStore(b) as s:
            receiver=s.unlock(PW); s.pin(sender.bundle,sender.id,receiver)
            store=EvidenceStore(self.path/'evidence.db')
            try:
                result,record,chain,_=store.accept(receiver,package,s.trust(receiver))
                self.assertEqual(result,data)
                self.assertEqual(verify_evidence(result,record,chain,s.trust(receiver))[0],receiver.id)
            finally: store.close()
