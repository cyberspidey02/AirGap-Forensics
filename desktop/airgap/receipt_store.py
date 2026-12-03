"""AGF1 outbound offer journal and independently authenticated receipts."""
import sqlite3
from .core import pack, unpack, read_signed, verify, offer_header, signed_id, handover_id, require

class ReceiptStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS outbound (session TEXT PRIMARY KEY, offer BLOB NOT NULL, passport BLOB NOT NULL, receipt BLOB)')
    def close(self):
        self.db.close()
    def record(self, package, passport, own, trust):
        offer = unpack(package)['offer']
        h, _, _ = offer_header(offer, trust)
        p = read_signed(passport)
        verify(passport, p['origin'], trust)
        require(h['sender'] == own and h['passport'] == signed_id(passport), 'Offer/passport mismatch')
        with self.db:
            self.db.execute('INSERT INTO outbound(session,offer,passport) VALUES(?,?,?)', (h['session'],pack(offer),pack(passport)))
        return h['session']
    def accept(self, raw, own, trust):
        require(0 < len(raw) <= 4096, 'Invalid receipt size')
        receipt = unpack(raw)
        require(isinstance(receipt,dict) and set(receipt)=={'payload','signature'}, 'Invalid receipt fields')
        r = read_signed(receipt)
        require(set(r)=={'kind','session','offer','recipient','received_at'} and r['kind']=='receipt' and isinstance(r['received_at'],str), 'Invalid receipt payload')
        row=self.db.execute('SELECT offer,passport,receipt FROM outbound WHERE session=?',(r['session'],)).fetchone()
        require(row is not None, 'Unknown outgoing session')
        offer, passport = unpack(row[0]), unpack(row[1])
        h, _, _ = offer_header(offer, trust)
        require(h['sender']==own and r['recipient']==h['recipient'] and r['session']==h['session'] and r['offer']==signed_id(offer), 'Receipt does not match outgoing offer')
        verify(receipt, h['recipient'], trust)
        require(row[2] is None, 'Receipt already recorded')
        pair={'offer':offer,'receipt':receipt}
        with self.db:
            result=self.db.execute('UPDATE outbound SET receipt=? WHERE session=? AND receipt IS NULL',(pack(receipt),r['session']))
            require(result.rowcount==1,'Receipt already recorded')
        return {'session':r['session'],'recipient':r['recipient'],'head':handover_id(pair),'passport':read_signed(passport)}
    def history(self):
        return [(session,read_signed(unpack(p)), receipt is not None) for session,p,receipt in self.db.execute('SELECT session,passport,receipt FROM outbound ORDER BY rowid DESC')]
