"""Standalone offline verifier. Requires only evidence, proof and trusted public keys."""
import argparse, json, sys
from pathlib import Path
from airgap.core import MAX_FILE
from airgap.identity_store import default_state_dir
from airgap.forensic_verifier import MAX_PROOF, read_limited, load_trust, verify_proof, export_first_hop

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    for cmd in ('export','verify'):
        a=sub.add_parser(cmd)
        a.add_argument('--evidence',required=True)
        a.add_argument('--trust',nargs='+',required=True,help='Public identity JSON files with independently confirmed fingerprints')
        a.add_argument('--proof',required=True)
        if cmd=='export':
            a.add_argument('--session',required=True)
            a.add_argument('--db',default=str(default_state_dir()/'outbound.sqlite3'))
        else:
            a.add_argument('--expected-head',help='Independently retained custody checkpoint')
    a=p.parse_args()
    try:
        data=read_limited(a.evidence,MAX_FILE); trust=load_trust(a.trust)
        if a.command=='export':
            raw=export_first_hop(a.db,a.session,data,trust)
            with Path(a.proof).open('xb') as f: f.write(raw)
            print('Verified first-hop proof exported:',a.proof)
        else: raw=read_limited(a.proof,MAX_PROOF)
        report=verify_proof(data,raw,trust,getattr(a,'expected_head',None))
        print('PASS: Evidence content, passport signature and custody signatures verified.')
        print(json.dumps(report,indent=2,ensure_ascii=True))
        if not report['checkpoint_verified']:
            print('NOTE: No independent checkpoint supplied. A valid shortened chain cannot be excluded.')
        print('Timestamps and key ownership are not independently established by this verifier.')
        return 0
    except Exception as e:
        print('FAIL:',str(e) or type(e).__name__,file=sys.stderr); return 1

if __name__=='__main__': sys.exit(main())
