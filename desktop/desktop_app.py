"""AirGap Forensics Phase 3 desktop optical sender (Tk/AGF1)."""
import argparse
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from pathlib import Path
from airgap.core import Identity, FrameCollector, open_transfer, verify_evidence, read_signed, sha, MAX_FILE
from airgap.identity_store import IdentityStore, read_bundle, write_bundle
from airgap.optical import prepare, matrix, render_ppm, identity_text
from airgap.receipt_store import ReceiptStore
from airgap.spider_theme import apply_theme, brand, BG, PANEL, FIELD, RED, FG, MUTED, GREEN

class AirGapApp:
    def __init__(self, root, store, identity, demo_receiver=None):
        self.root, self.store, self.identity, self.demo_receiver = root, store, identity, demo_receiver
        self.receipts = ReceiptStore(store.directory / "outbound.sqlite3") if store is not None else None
        self.receipt_camera=None
        self.package = None; self.sequence=[]; self.index=0; self.timer=None; self.photo=None; self.matrices={}
        self.root.title('AirGap Forensics | Optical Evidence Sender')
        self.root.geometry('1280x800'); self.root.minsize(1050,650)
        apply_theme(root)
        brand(root,'DEMO PROFILE — temporary test keys' if demo_receiver else f'OFFLINE EVIDENCE TRANSFER  |  {identity.label}')
        footer=tk.Frame(root,bg=BG,highlightbackground=RED,highlightthickness=1); footer.pack(side='bottom',fill='x')
        tk.Label(footer,text='●  LOCAL WORKSPACE',bg=BG,fg=GREEN,font=('Segoe UI',10,'bold'),padx=14,pady=7).pack(side='left')
        tk.Label(footer,text='AGF1  |  OPTICAL EVIDENCE TRANSFER & VERIFICATION',bg=BG,fg=MUTED,font=('Segoe UI',9),padx=12).pack(side='right')
        main=ttk.Frame(root,padding=10,style='Workspace.TFrame'); main.pack(fill='both',expand=True)
        sidebar=ttk.Frame(main); sidebar.pack(side='left',fill='y')
        left_canvas=tk.Canvas(sidebar,background=PANEL,highlightthickness=0,width=300)
        left_scroll=ttk.Scrollbar(sidebar,orient='vertical',command=left_canvas.yview)
        left_canvas.configure(yscrollcommand=left_scroll.set); left_scroll.pack(side='right',fill='y'); left_canvas.pack(side='left',fill='y',expand=True)
        left=ttk.Frame(left_canvas,padding=12); left_id=left_canvas.create_window((0,0),window=left,anchor='nw')
        def fit_left(event=None):
            left_canvas.configure(scrollregion=left_canvas.bbox('all'))
            # Fixed-width sidebar; resize only the interior window.
        left.bind('<Configure>',fit_left)
        left_canvas.bind('<Configure>',lambda event:left_canvas.itemconfigure(left_id,width=event.width))

        results=tk.Frame(main,bg=PANEL,highlightbackground='#73303b',highlightthickness=1,padx=12,pady=12,width=295); results.pack(side='right',fill='y',padx=(8,0)); results.pack_propagate(False)
        right=tk.Frame(main,bg=PANEL,highlightbackground='#73303b',highlightthickness=1,padx=10,pady=10); right.pack(side='left',fill='both',expand=True,padx=(8,0))
        ttk.Label(results,text='TRANSFER STATUS',style='Section.TLabel').pack(anchor='w',pady=(0,8))
        self.delivery=tk.StringVar(value='No authenticated delivery yet.')
        delivery_label=tk.Label(results,textvariable=self.delivery,wraplength=255,justify='left',anchor='w',fg=FG,bg=FIELD,padx=10,pady=10,highlightbackground='#73303b',highlightthickness=1,font=('Segoe UI',10,'bold'))
        delivery_label.pack(fill='x',pady=(0,8))
        def delivery_color(*_):
            good=self.delivery.get().startswith(('RECEIPT VERIFIED','Local protocol verification: PASS'))
            delivery_label.configure(fg=GREEN if good else FG,bg='#10271c' if good else FIELD)
        self.delivery.trace_add('write',delivery_color)
        ttk.Separator(results).pack(fill='x',pady=6)
        ttk.Label(results,text='EVIDENCE DETAILS',style='Section.TLabel').pack(anchor='w')
        self.details=tk.StringVar(value='No evidence prepared.')
        detail= tk.Text(results,height=10,wrap='word',bg=FIELD,fg=FG,relief='flat',font=('Segoe UI',10),padx=8,pady=8)
        detail.pack(fill='x',pady=6)
        def sync_details(*_):
            detail.configure(state='normal'); detail.delete('1.0','end'); detail.insert('1.0',self.details.get()); detail.configure(state='disabled')
        self.details.trace_add('write',sync_details); sync_details()
        ttk.Label(results,text='ACTIVITY LOG',style='Section.TLabel').pack(anchor='w',pady=(8,4))
        self.log=tk.Text(results,wrap='word',bg=FIELD,fg=FG,relief='flat',font=('Segoe UI',9),padx=8,pady=8,state='disabled')
        self.log.pack(fill='both',expand=True)
        if not demo_receiver: ttk.Button(results,text='View transfer history',command=self.history).pack(fill='x',pady=(8,0))
        self.log_event('Application ready.')

        self.path=tk.StringVar(); self.case=tk.StringVar(value='TA2-DEMO'); self.peer=tk.StringVar(); self.interval=tk.StringVar(value='450')
        def card(title):
            outer=tk.Frame(left,bg=PANEL,highlightbackground='#73303b',highlightthickness=1)
            outer.pack(fill='x',pady=(0,7))
            head=tk.Canvas(outer,height=25,bg='#191014',highlightthickness=0)
            head.pack(fill='x')
            def draw(e):
                from airgap.spider_theme import web
                head.delete('all'); web(head,e.width-1,0,44,-1)
                head.create_text(8,12,anchor='w',text=title,fill=FG,font=('Segoe UI',10,'bold'))
                head.create_line(0,24,e.width,24,fill='#73303b')
            head.bind('<Configure>',draw)
            inner=ttk.Frame(outer,padding=(7,4)); inner.pack(fill='x'); return inner
        device=card('01  DEVICE IDENTITY')
        ttk.Label(device,text=identity.label,style='Muted.TLabel').pack(anchor='w')
        ttk.Button(device,text='Show public identity QR',command=self.show_identity).pack(fill='x',pady=2)
        ttk.Button(device,text='Export public identity JSON',command=self.export_identity).pack(fill='x',pady=2)
        recipient_card=card('02  TRUSTED RECIPIENT')
        self.combo=ttk.Combobox(recipient_card,textvariable=self.peer,state='readonly',width=25); self.combo.pack(fill='x')
        if not demo_receiver: ttk.Button(recipient_card,text='Import & verify recipient JSON',command=self.import_peer).pack(fill='x',pady=2)
        evidence_card=card('03  EVIDENCE FILE  /  128 KiB')
        ttk.Entry(evidence_card,textvariable=self.path,width=25,state='readonly').pack(fill='x')
        ttk.Button(evidence_card,text='Browse file',command=self.browse).pack(fill='x',pady=2)
        case_card=card('04  CASE IDENTIFIER')
        ttk.Entry(case_card,textvariable=self.case).pack(fill='x')
        ttk.Button(left,text='Prepare encrypted transfer',style='Primary.TButton',command=self.prepare).pack(fill='x',pady=3)
        ttk.Button(left,text='Export encrypted package (.agf)',command=self.export_package).pack(fill='x',pady=3)
        if demo_receiver: ttk.Button(left,text='Verify local demo (no camera)',command=self.verify_demo).pack(fill='x',pady=3)
        else:
            ttk.Button(left,text='Import & verify signed receipt',command=self.import_receipt).pack(fill='x',pady=3)
            ttk.Button(left,text='Scan signed receipt QR',command=self.scan_receipt).pack(fill='x',pady=3)
            ttk.Button(left,text='Transfer history',command=self.history).pack(fill='x',pady=3)
        ttk.Label(right,text='OPTICAL TRANSMISSION',style='Section.TLabel').pack(anchor='w',pady=(0,5))
        controls=ttk.Frame(right); controls.pack(fill='x')
        for i,(title,cmd) in enumerate([('Start',self.start),('Pause',self.stop),('Previous',lambda:self.step(-1)),('Next',lambda:self.step(1))]):
            controls.columnconfigure(i,weight=1)
            ttk.Button(controls,text=title,command=cmd,style='Primary.TButton' if title=='Start' else 'TButton').grid(row=0,column=i,padx=2,sticky='ew')
        ttk.Label(controls,text='Frame interval (ms)').grid(row=1,column=0,columnspan=2,sticky='w',pady=4)
        ttk.Combobox(controls,textvariable=self.interval,values=('250','450','700','1000'),state='readonly',width=6).grid(row=1,column=2,columnspan=2,sticky='e',pady=4)
        self.status=tk.StringVar(value='Select a trusted recipient and evidence file.')
        self.counter=ttk.Label(right,textvariable=self.status,wraplength=380,justify='center'); self.counter.pack(pady=7); self.progress=ttk.Progressbar(right,maximum=1,value=0); self.progress.pack(fill='x',pady=(0,5))
        self.canvas=tk.Label(right,bg='white',borderwidth=0,highlightbackground=RED,highlightthickness=2); self.canvas.pack(fill='both',expand=True)
        self.canvas.bind('<Configure>',self.on_resize)
        right.bind('<Configure>',lambda e:self.counter.configure(wraplength=max(180,e.width-25)))
        ttk.Label(right,text='AGF1  /  Repeated frames  /  No network transport',style='Muted.TLabel',wraplength=345,justify='center').pack(pady=6)
        self.refresh_peers(); self.root.protocol('WM_DELETE_WINDOW',self.close)
    def log_event(self, text):
        from datetime import datetime
        self.log.configure(state='normal'); self.log.insert('end',datetime.now().strftime('%H:%M:%S')+'  '+text+'\n')
        if int(self.log.index('end-1c').split('.')[0])>120:self.log.delete('1.0','21.0')
        self.log.see('end'); self.log.configure(state='disabled')
    def refresh_peers(self):
        self.peers=({self.demo_receiver.id:self.demo_receiver.bundle} if self.demo_receiver else self.store.peers())
        self.display={f"{b['label']}  [{k[:12]}…]": k for k,b in self.peers.items()}
        self.combo['values']=list(self.display); self.peer.set(next(iter(self.display),''))
    def trust(self): return {self.identity.id:self.identity.bundle,**self.peers}
    def guarded(self, fn):
        try: return fn()
        except Exception as exc: self.log_event('Rejected: '+(str(exc) or type(exc).__name__)); messagebox.showerror('AirGap Forensics',str(exc) or type(exc).__name__,parent=self.root)
    def import_peer(self):
        def action():
            path=filedialog.askopenfilename(parent=self.root,filetypes=[('Public JSON','*.json'),('All files','*.*')]);
            if not path:return
            bundle=read_bundle(path)
            expected=simpledialog.askstring('Verify identity','Enter the full SHA-256 fingerprint displayed by the recipient on their own device. Do not copy from the imported file.',parent=self.root)
            if expected is None:return
            self.store.pin(bundle,expected.strip().lower(),self.identity); self.refresh_peers()
            self.status.set('Trusted recipient registered.'); self.log_event('Recipient fingerprint verified and registered.')
        self.guarded(action)
    def browse(self):
        p=filedialog.askopenfilename(parent=self.root)
        if p:self.path.set(p)
    def export_identity(self):
        def action():
            p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.json',initialfile='desktop-public.json')
            if p:write_bundle(p,self.identity); messagebox.showinfo('Identity exported','Only public keys were exported.',parent=self.root)
        self.guarded(action)
    def show_identity(self):
        self.stop(); self.sequence=[]; self.package=None; self.matrices={}; self.details.set('Public identity QR. No evidence prepared.')
        self.progress.configure(value=0); self.delivery.set('Public identity QR — no evidence transfer.'); self.current_text=identity_text(self.identity.bundle); self.status.set('Public identity QR — verify full fingerprint independently:\n'+self.identity.id); self.paint()
    def prepare(self):
        def action():
            self.stop(); self.sequence=[]; self.package=None; self.matrices={}; self.current_text=None; self.canvas.configure(image=''); self.details.set('No evidence prepared.'); self.status.set('Select a trusted recipient and evidence file.'); self.progress.configure(value=0); self.delivery.set('No authenticated delivery yet.')
            if not self.path.get() or self.peer.get() not in self.display:raise ValueError('Select a file and a trusted recipient first.')
            recipient=self.peers[self.display[self.peer.get()]]
            self.package,evidence,self.sequence=prepare(self.identity,recipient,self.path.get(),self.case.get().strip(),self.trust())
            if self.receipts is not None: self.receipts.record(self.package,evidence,self.identity.id,self.trust())
            p=read_signed(evidence); self.index=0
            self.details.set(f"Recipient: {recipient['label']}\nEvidence: {p['filename']}\nCase: {p['case_id']}\nSize: {p['size']} bytes\nSHA-256: {p['sha256']}\nEncrypted package: {len(self.package)} bytes\nQR frames: {len(self.sequence)}")
            self.delivery.set('Prepared — awaiting a signed recipient receipt.' if not self.demo_receiver else 'Local demo — no delivery receipt.')
            self.log_event(f"Prepared {p['filename']} | {len(self.sequence)} frames")
            self.show_frame()
        self.guarded(action)
    def export_package(self):
        def action():
            if self.package is None:raise ValueError('Prepare a transfer first.')
            p=filedialog.asksaveasfilename(parent=self.root,defaultextension='.agf',initialfile='evidence.agf')
            if p:
                with Path(p).open('xb') as f:f.write(self.package)
                messagebox.showinfo('Export complete','Encrypted package saved. This is not a signed delivery receipt.',parent=self.root)
        self.guarded(action)
    def show_frame(self):
        self.progress.configure(maximum=len(self.sequence),value=self.index+1); self.current_text=self.sequence[self.index]; self.status.set(f'Frame {self.index+1} / {len(self.sequence)} — '+('playing' if self.timer is not None else 'paused')); self.paint()
    def paint(self):
        if not getattr(self,'current_text',None):return
        target=max(180,min(self.canvas.winfo_width(),self.canvas.winfo_height())-12)
        if self.current_text not in self.matrices:
            if len(self.matrices)>=32:self.matrices.clear()
            self.matrices[self.current_text]=matrix(self.current_text)
        self.photo=tk.PhotoImage(data=render_ppm(self.matrices[self.current_text],target),format='PPM'); self.canvas.configure(image=self.photo)
    def on_resize(self,event):
        if getattr(self,'current_text',None):self.paint()
    def start(self):
        if not self.sequence:return
        if self.timer is None:self.timer=self.root.after(int(self.interval.get()),self.tick); self.show_frame()
    def tick(self):
        self.timer=None
        if not self.sequence:return
        self.index=(self.index+1)%len(self.sequence); self.timer=self.root.after(int(self.interval.get()),self.tick); self.show_frame()
    def stop(self):
        if self.timer is not None:self.root.after_cancel(self.timer); self.timer=None
        if self.sequence:self.show_frame()
    def step(self,delta):
        if self.sequence:self.stop(); self.index=(self.index+delta)%len(self.sequence); self.show_frame()
    def verify_demo(self):
        def action():
            if not self.sequence:raise ValueError('Prepare a demo transfer first.')
            collector=FrameCollector()
            for text in reversed(self.sequence):collector.add(text)
            data,evidence,chain,_,_=open_transfer(self.demo_receiver,collector.finish(),self.trust()); verify_evidence(data,evidence,chain,self.trust())
            self.delivery.set('Local protocol verification: PASS (no camera or receipt).'); self.log_event('Local demo verified.')
            messagebox.showinfo('Local protocol verification',f'Verified evidence: {len(data)} bytes\nSHA-256: {sha(data)}\nNo camera or delivery receipt used.',parent=self.root)
        self.guarded(action)
    def import_receipt(self):
        def action():
            self.stop()
            p=filedialog.askopenfilename(parent=self.root,filetypes=[('Signed receipt','*.json'),('All files','*.*')])
            if not p:return
            with Path(p).open('rb') as f: raw=f.read(4097)
            self.accept_receipt(raw)
        self.guarded(action)
    def accept_receipt(self,raw):
        def action():
            result=self.receipts.accept(raw,self.identity.id,self.trust())
            self.status.set('Signed delivery receipt verified.'); self.delivery.set(f"RECEIPT VERIFIED\n{result['passport']['filename']}\nSession: {result['session']}\nCustody head: {result['head']}"); self.log_event('Authenticated receipt: '+result['session'])
            messagebox.showinfo('Authenticated delivery',f"Receipt signature: VALID\nEvidence: {result['passport']['filename']}\nSession: {result['session']}\nCustody head: {result['head']}",parent=self.root)
        self.guarded(action)
    def scan_receipt(self):
        def action():
            self.stop()
            if self.receipt_camera is not None and not self.receipt_camera.closed:
                self.receipt_camera.window.lift(); return
            from airgap.receipt_camera import ReceiptCamera
            self.receipt_camera=ReceiptCamera(self.root,self.accept_receipt)
        self.guarded(action)
    def history(self):
        def action():
            w=tk.Toplevel(self.root); w.title('Transfer history'); w.geometry('900x400'); w.configure(bg=BG)
            tree=ttk.Treeview(w,columns=('session','file','case','status'),show='headings')
            for k,title,width in [('session','Session',260),('file','Evidence',200),('case','Case',180),('status','Delivery status',180)]:
                tree.heading(k,text=title); tree.column(k,width=width)
            for session,p,accepted in self.receipts.history():tree.insert('', 'end', values=(session,p['filename'],p['case_id'],'Receipt verified' if accepted else 'Awaiting receipt'))
            scroll=ttk.Scrollbar(w,orient='vertical',command=tree.yview); tree.configure(yscrollcommand=scroll.set); scroll.pack(side='right',fill='y'); tree.pack(fill='both',expand=True)
        self.guarded(action)
    def close(self):
        self.stop()
        if self.receipt_camera is not None:self.receipt_camera.close()
        if self.receipts is not None:self.receipts.close()
        self.root.destroy()

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--demo',action='store_true',help='temporary identities, no real profile changes'); args=parser.parse_args()
    root=tk.Tk(); root.withdraw()
    try:
        if args.demo:
            AirGapApp(root,None,Identity.create('Desktop demo'),Identity.create('Receiver demo')); root.deiconify(); root.mainloop()
        else:
            with IdentityStore() as store:
                password=simpledialog.askstring('Unlock AirGap','Enter your desktop identity passphrase:',show='*',parent=root)
                if password is None:return
                identity=store.unlock(password); del password
                AirGapApp(root,store,identity); root.deiconify(); root.mainloop()
    except Exception as exc:
        messagebox.showerror('AirGap Forensics',str(exc) or type(exc).__name__,parent=root)
    finally:
        try:root.destroy()
        except tk.TclError:pass
if __name__=='__main__':main()
