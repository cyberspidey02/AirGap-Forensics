"""Public-key-only verification of exported AGF1 evidence custody proofs."""
import sqlite3
from pathlib import Path
from .core import (MAX_FILE, MAX_CHAIN, ZERO, pack, unpack, require, sha,
                   verify_evidence, read_signed, offer_header, handover_id)
from .identity_store import read_bundle, validate_bundle
from .core import fingerprint

MAX_PROOF = 512 * 1024

def read_limited(path, limit):
    with Path(path).open('rb') as f:
        raw=f.read(limit+1)
    require(0<len(raw)<=limit, 'invalid file size')
    return raw

def load_trust(paths):
    result={}
    for path in paths:
        bundle=read_bundle(path)
        result[fingerprint(bundle)]=bundle
    require(bool(result), 'at least one independently trusted public key required')
    return result

def verify_proof(data, raw, trust, expected_head=None):
    require(0<len(raw)<=MAX_PROOF, 'invalid proof size')
    proof=unpack(raw)
    require(isinstance(proof,dict) and set(proof)=={'format','passport','chain'} and proof['format']=='AGF1-PROOF-1','invalid proof format')
    passport,chain=proof['passport'],proof['chain']
    require(isinstance(chain,list) and 1<=len(chain)<=MAX_CHAIN,'proof must contain at least one completed handover')
    for pair in chain:
        require(isinstance(pair,dict) and set(pair)=={'offer','receipt'},'invalid handover fields')
    current,head=verify_evidence(data,passport,chain,trust,expected_head)
    p=read_signed(passport)
    timeline=[]
    for pair in chain:
        h,_,_=offer_header(pair['offer'],trust)
        r=read_signed(pair['receipt'])
        timeline.append({'session':h['session'],'sender':h['sender'],'recipient':h['recipient'], 'offered_at':h['created_at'],'received_at':r['received_at'],'head':handover_id(pair)})
    return {'case':p['case_id'],'evidence_id':p['evidence_id'],'filename':p['filename'],'size':len(data),'sha256':sha(data),'origin':p['origin'],'current_custodian':current,'custody_head':head,'checkpoint_verified':expected_head is not None,'handovers':timeline}

def export_first_hop(db_path,session,data,trust):
    # Read only; never change the outgoing journal. It stores no prior chain.
    uri=Path(db_path).resolve().as_uri()+'?mode=ro'
    db=sqlite3.connect(uri,uri=True)
    try:
        row=db.execute('SELECT offer,passport,receipt FROM outbound WHERE session=?',(session,)).fetchone()
    finally:
        db.close()
    require(row is not None and row[2] is not None,'session has no verified receipt')
    offer,passport,receipt=map(unpack,row)
    h,_,_=offer_header(offer,trust)
    require(h['session']==session and h['previous']==ZERO,'not a first-hop session; full prior chain required')
    raw=pack({'format':'AGF1-PROOF-1','passport':passport,'chain':[{'offer':offer,'receipt':receipt}]})
    verify_proof(data,raw,trust)
    return raw
