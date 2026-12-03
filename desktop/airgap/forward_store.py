"""Receive and verify a subsequent handover, keeping only ciphertext in the local journal."""
import sqlite3
from .core import open_transfer, verify_evidence, sign, signed_id, pack, unpack, now, require, verify, handover_id
from .forensic_verifier import verify_proof

class ForwardStore:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS incoming_forward (session TEXT PRIMARY KEY, package BLOB NOT NULL, receipt BLOB NOT NULL)')
    def close(self): self.db.close()
    def _opened(self,identity,package,trust,expected_previous=None):
        data,p,chain,offer,h=open_transfer(identity,package,trust)
        require(len(chain)>0,'Not a forwarded evidence package')
        verify_evidence(data,p,chain,trust,expected_previous)
        return data,p,chain,offer,h
    def _result(self,identity,opened,receipt,trust):
        data,p,chain,offer,h=opened
        r=verify(receipt,identity.id,trust)
        require(r.get('kind')=='receipt' and r.get('session')==h['session'] and r.get('offer')==signed_id(offer) and r.get('recipient')==identity.id,'Stored receipt mismatch')
        complete=chain+[{'offer':offer,'receipt':receipt}]
        proof=pack({'format':'AGF1-PROOF-1','passport':p,'chain':complete})
        report=verify_proof(data,proof,trust)
        return data,proof,pack(receipt),report
    def accept(self,identity,package,trust,expected_previous=None):
        opened=self._opened(identity,package,trust,expected_previous); h=opened[-1]
        require(self.db.execute('SELECT 1 FROM incoming_forward WHERE session=?',(h['session'],)).fetchone() is None,'Session already accepted (replay)')
        receipt=sign(identity,{'kind':'receipt','session':h['session'],'offer':signed_id(opened[-2]),'recipient':identity.id,'received_at':now()})
        result=self._result(identity,opened,receipt,trust)
        with self.db:
            try: self.db.execute('INSERT INTO incoming_forward VALUES(?,?,?)',(h['session'],package,pack(receipt)))
            except sqlite3.IntegrityError as e: raise ValueError('Session already accepted (replay)') from e
        return result
    def reopen(self,identity,session,trust,expected_previous=None):
        row=self.db.execute('SELECT package,receipt FROM incoming_forward WHERE session=?',(session,)).fetchone()
        require(row is not None,'Unknown incoming session')
        opened=self._opened(identity,row[0],trust,expected_previous); require(opened[-1]['session']==session,'Stored session mismatch')
        return self._result(identity,opened,unpack(row[1]),trust)
