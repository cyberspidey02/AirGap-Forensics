"""Local webcam scanner; worker never touches Tk or SQLite."""
import queue
import threading
import tkinter as tk
from tkinter import ttk
from .receipt_optical import ReceiptCollector

def decode_qr(detector, image):
    import cv2
    gray=cv2.cvtColor(image,cv2.COLOR_BGR2GRAY) if image.ndim==3 else image
    text, _, _ = detector.detectAndDecode(gray)
    if text:return text
    if hasattr(cv2, "QRCodeDetectorAruco"):
        text, _, _ = cv2.QRCodeDetectorAruco().detectAndDecode(gray)
        if text:return text
    # Resize on failure; detector behaviour depends on module pixel size.
    for scale in (1.4,0.75):
        resized=cv2.resize(gray,None,fx=scale,fy=scale,interpolation=cv2.INTER_NEAREST if scale>1 else cv2.INTER_AREA)
        text, _, _=detector.detectAndDecode(resized)
        if text:return text
    return ''

class ReceiptCamera:
    def __init__(self, parent, on_receipt, collector_factory=ReceiptCollector, prefix="AGR1|", label="Receipt"):
        import cv2
        self.cv=cv2; self.parent=parent; self.on_receipt=on_receipt
        self.collector_factory=collector_factory; self.prefix=prefix; self.label=label
        self.collector=collector_factory(); self.stop_event=threading.Event(); self.worker=None
        self.images=queue.Queue(maxsize=1); self.events=queue.Queue(maxsize=32); self.timer=None; self.closed=False
        self.window=tk.Toplevel(parent); self.window.title('Scan optical '+label.lower()); self.window.geometry('780x650'); self.window.transient(parent)
        self.window.protocol('WM_DELETE_WINDOW',self.close); self.window.configure(bg='#09090d')
        self.status=tk.StringVar(value='Choose camera and click Start camera.'); self.index=tk.StringVar(value='0')
        controls=ttk.Frame(self.window,padding=8); controls.pack(fill='x')
        ttk.Label(controls,text='Camera index').pack(side='left'); ttk.Combobox(controls,textvariable=self.index,values=('0','1','2','3'),state='readonly',width=4).pack(side='left',padx=5)
        self.start_button=ttk.Button(controls,text='Start camera',command=self.start); self.start_button.pack(side='left',padx=4)
        ttk.Button(controls,text='Reset collection',command=self.reset).pack(side='left',padx=4)
        ttk.Button(controls,text='Close',command=self.close).pack(side='right')
        self.preview=tk.Label(self.window,bg='#0e151d'); self.preview.pack(fill='both',expand=True,padx=8)
        ttk.Label(self.window,textvariable=self.status,wraplength=720,justify='left',padding=10).pack(fill='x')
        self.timer=self.window.after(60,self.poll)
    def start(self):
        if self.worker is not None and self.worker.is_alive():return
        self.stop_event.clear(); self.start_button.configure(state='disabled'); self.status.set('Opening camera…')
        self.worker=threading.Thread(target=self.capture,args=(int(self.index.get()),),daemon=True); self.worker.start()
    def emit(self, kind, value):
        try:self.events.put_nowait((kind,value))
        except queue.Full:pass
    def capture(self, index):
        cv=self.cv; cap=None
        try:
            cap=cv.VideoCapture(index)
            if not cap.isOpened():raise RuntimeError('Camera unavailable. Close other camera apps, check Windows camera privacy settings, or try index 1.')
            cap.set(cv.CAP_PROP_FRAME_WIDTH,1280); cap.set(cv.CAP_PROP_FRAME_HEIGHT,720)
            detector=cv.QRCodeDetector(); self.emit('ready','Camera ready. Hold the full phone QR inside the preview.')
            failed=0
            while not self.stop_event.is_set():
                ok,frame=cap.read()
                if not ok:
                    failed+=1
                    if failed>=10:raise RuntimeError('Camera stopped delivering frames.')
                    self.stop_event.wait(.1); continue
                failed=0
                text=decode_qr(detector,frame)
                if text.startswith(self.prefix):self.emit('code',text)
                h,w=frame.shape[:2]; scale=min(1,720/w,480/h)
                if scale<1:frame=cv.resize(frame,(max(1,int(w*scale)),max(1,int(h*scale))))
                ok, encoded=cv.imencode('.ppm',frame)
                if ok:
                    try:self.images.get_nowait()
                    except queue.Empty:pass
                    try:self.images.put_nowait(encoded.tobytes())
                    except queue.Full:pass
        except Exception as e:self.emit('error',str(e))
        finally:
            if cap is not None:cap.release()
            self.emit('done','')
    def reset(self):
        self.collector=self.collector_factory()
        while True:
            try:self.events.get_nowait()
            except queue.Empty:break
        self.status.set('Collection reset. Show one sequence only.')
    def poll(self):
        if self.closed:return
        try:
            data=self.images.get_nowait(); self.photo=tk.PhotoImage(data=data,format='PPM'); self.preview.configure(image=self.photo)
        except queue.Empty:pass
        for _ in range(32):
            try:kind,value=self.events.get_nowait()
            except queue.Empty:break
            if kind in ('ready','error'):self.status.set(value)
            elif kind=='done':self.start_button.configure(state='normal')
            elif kind=='code':
                try:
                    count,total=self.collector.add(value); self.status.set(f'{self.label} frames: {count}/{total}')
                    if self.collector.complete:
                        raw=self.collector.finish(); self.close(); self.on_receipt(raw); return
                except Exception as e:self.status.set(str(e)+' — reset and rescan if needed.')
        self.timer=self.window.after(60,self.poll)
    def close(self):
        if self.closed:return
        self.closed=True; self.stop_event.set()
        if self.timer is not None:self.window.after_cancel(self.timer)
        self.window.destroy()
