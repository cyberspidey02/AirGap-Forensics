"""Real cryptography + frame reconstruction demo; optical hardware is not used yet."""
import argparse, random, tempfile, os
from pathlib import Path
from airgap.core import *

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('file',type=Path); args=parser.parse_args()
    with args.file.open('rb') as f: data=f.read(MAX_FILE+1)
    a,b=Identity.create('Desktop demo'),Identity.create('Receiver demo')
    trust=trust_map(a.bundle,b.bundle)  # in-process demo; real pairing requires fingerprint verification
    p=passport(a,data,args.file.name,'TA2-DEMO'); pkg=create_transfer(a,b.bundle,data,p,[],trust)
    seq=frames(pkg); missing=seq.pop(0); random.shuffle(seq); collector=FrameCollector()
    for text in seq: collector.add(text); collector.add(text)
    print('Collected:',len(collector.parts),'of',collector.total,'unique frames; one intentionally missing')
    collector.add(missing); reconstructed=collector.finish()
    with tempfile.TemporaryDirectory() as td:
        store=EvidenceStore(os.path.join(td,'demo.db'))
        try:
            received,p,chain,receipt=store.accept(b,reconstructed,trust)
            owner,head=verify_evidence(received,p,chain,trust)
            print('Original SHA-256:',sha(data)); print('Received SHA-256:',sha(received))
            print('Byte-for-byte match:',received==data)
            print('Signed receipt verified:',owner==b.id); print('Custody head:',head)
            try: store.accept(b,reconstructed,trust)
            except ProtocolError as exc: print('Replay rejected:',exc)
        finally: store.close()
    print('PASS: local protocol demo. No physical camera transfer performed.')

if __name__=='__main__': main()
