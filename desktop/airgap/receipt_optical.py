"""AGR1 optical envelope for existing signed AGF1 receipt bytes."""
import re
from .core import require, sha, b64, unb64
CHUNK=96
MAX_RECEIPT=4096
MAX_FRAMES=(MAX_RECEIPT+CHUNK-1)//CHUNK

def receipt_frames(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=MAX_RECEIPT,'Invalid receipt size')
    tag=sha(raw)
    chunks=[raw[i:i+CHUNK] for i in range(0,len(raw),CHUNK)]
    return [f'AGR1|{tag}|{i}|{len(chunks)}|{b64(c)}' for i,c in enumerate(chunks)]

class ReceiptCollector:
    def __init__(self):
        self.tag=None; self.total=0; self.parts={}
    def add(self,text):
        require(isinstance(text,str) and 0<len(text)<=300,'Invalid receipt frame size')
        f=text.split('|'); require(len(f)==5 and f[0]=='AGR1','Not an AGR1 receipt frame')
        _,tag,idx,count,encoded=f
        require(re.fullmatch('[0-9a-f]{64}',tag) is not None and re.fullmatch('[0-9]{1,2}',idx) is not None and re.fullmatch('[0-9]{1,2}',count) is not None,'Invalid receipt frame header')
        i,n=int(idx),int(count); require(1<=n<=MAX_FRAMES and 0<=i<n,'Invalid receipt frame index')
        chunk=unb64(encoded); require(b64(chunk)==encoded and 0<len(chunk)<=CHUNK and (i==n-1 or len(chunk)==CHUNK),'Invalid receipt chunk')
        require(i*CHUNK+len(chunk)<=MAX_RECEIPT,'Receipt exceeds size limit')
        if self.tag is None: self.tag,self.total=tag,n
        require((tag,n)==(self.tag,self.total),'Different receipt; reset before switching')
        if i in self.parts: require(self.parts[i]==chunk,'Conflicting duplicate receipt frame')
        else: self.parts[i]=chunk
        return len(self.parts),self.total
    @property
    def complete(self): return self.total>0 and len(self.parts)==self.total
    def finish(self):
        require(self.complete,'Receipt incomplete')
        raw=b''.join(self.parts[i] for i in range(self.total))
        require(0<len(raw)<=MAX_RECEIPT and sha(raw)==self.tag,'Receipt transport digest mismatch')
        return raw
