"""Receive a forwarded AGF1 package using the existing permanent desktop identity."""
import argparse, json, sys
from getpass import getpass
from pathlib import Path
from airgap.core import MAX_PACKAGE, require
from airgap.identity_store import IdentityStore
from airgap.forensic_verifier import read_limited
from airgap.forward_store import ForwardStore

def export(result,out):
    data,proof,receipt,report=result
    session=report['handovers'][-1]['session']
    path=Path(out)/session; path.mkdir(parents=True,exist_ok=False)
    for name,content in [('received-evidence.bin',data),('custody-proof.json',proof),('signed-receipt.json',receipt),('verification-report.json',json.dumps(report,indent=2).encode())]:
        with (path/name).open('xb') as f: f.write(content)
    print('PASS: Forwarded evidence and complete custody chain verified.')
    print('Handovers:',len(report['handovers'])); print('Evidence ID:',report['evidence_id']); print('SHA-256:',report['sha256']); print('Current custodian:',report['current_custodian']); print('Custody head:',report['custody_head']); print('Session:',session); print('Exported:',path)
    return path,report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True); g.add_argument('--camera',action='store_true'); g.add_argument('--package'); g.add_argument('--reopen')
    p.add_argument('--expected-previous',help='Independently retained exact previous custody head'); p.add_argument('--output',default='custody-results'); p.add_argument('--state-dir',default=None)
    a=p.parse_args()
    try:
        # Never overwrite existing exported evidence. A new output directory can be used with --reopen.
        with IdentityStore(a.state_dir) as identities:
            own=identities.unlock(getpass('Identity passphrase: ')); trust=identities.trust(own)
            journal=ForwardStore(identities.directory/'incoming_forward.sqlite3')
            try:
                def accept(raw):
                    result=journal.accept(own,raw,trust,a.expected_previous)
                    print('Accepted session:',result[3]['handovers'][-1]['session'],flush=True)
                    return export(result,a.output)
                if a.package: accept(read_limited(a.package,MAX_PACKAGE))
                elif a.reopen: export(journal.reopen(own,a.reopen,trust,a.expected_previous),a.output)
                else:
                    import tkinter as tk
                    from tkinter import ttk,messagebox
                    from airgap.receipt_camera import ReceiptCamera
                    from airgap.forward_optical import ForwardCollector
                    root=tk.Tk(); root.title('AirGap Forensics | Custody receiver'); root.geometry('680x300')
                    from airgap.spider_theme import apply_theme, brand
                    apply_theme(root); brand(root,'CUSTODY RECEIVER | VERIFIED HANDOVERS')
                    text=tk.StringVar(value='Receive forwarded evidence from a trusted custodian.'); ttk.Label(root,textvariable=text,wraplength=600,padding=16).pack(fill='both',expand=True)
                    status=[1]; camera=[None]
                    def callback(raw):
                        try:
                            path,report=accept(raw); status[0]=0; text.set(f"PASS — {len(report['handovers'])} handovers verified.\nExported to {path}"); messagebox.showinfo('Custody verified',text.get(),parent=root)
                        except Exception as e: text.set('FAIL: '+(str(e) or type(e).__name__)); messagebox.showerror('Forward rejected',text.get(),parent=root)
                    def scan():
                        if camera[0] and not camera[0].closed: return
                        camera[0]=ReceiptCamera(root,callback,ForwardCollector,'AGH1|','Evidence')
                    ttk.Button(root,text='Scan forwarded evidence QR',style='Primary.TButton',command=scan).pack(pady=4); ttk.Button(root,text='Close',command=lambda:close()).pack(pady=4)
                    def close():
                        if camera[0] and not camera[0].closed: camera[0].close()
                        root.destroy()
                    root.protocol('WM_DELETE_WINDOW',close); root.after(100,scan); root.mainloop(); return status[0]
            finally: journal.close()
        return 0
    except Exception as e: print('FAIL:',str(e) or type(e).__name__,file=sys.stderr); return 1
if __name__=='__main__': sys.exit(main())
