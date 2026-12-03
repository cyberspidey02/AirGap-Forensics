"""Small-module optical envelope for forwarded AGF1 packages (AGH1)."""
import re
from .core import require, sha, b64, unb64
CHUNK=96
LIMIT=32768
MAX_FRAMES=(LIMIT+CHUNK-1)//CHUNK

def forward_frames(raw):
    require(isinstance(raw,bytes) and 0<len(raw)<=LIMIT,'Invalid optical forward size')
    tag=sha(raw); n=(len(raw)+CHUNK-1)//CHUNK
    return [f'AGH1|{tag}|{i}|{n}|{b64(raw[i*CHUNK:(i+1)*CHUNK])}' for i in range(n)]

class ForwardCollector:
    def __init__(self): self.tag=None; self.total=0; self.parts={}
    def add(self,text):
        require(isinstance(text,str) and 0<len(text)<=300,'Invalid forward frame size')
        f=text.split('|'); require(len(f)==5 and f[0]=='AGH1','Not an AGH1 frame')
        _,tag,i,n,encoded=f
        require(re.fullmatch('[0-9a-f]{64}',tag) and re.fullmatch('[0-9]{1,3}',i) and re.fullmatch('[0-9]{1,3}',n),'Invalid forward frame header')
        i,n=int(i),int(n); require(1<=n<=MAX_FRAMES and 0<=i<n,'Invalid forward frame index')
        chunk=unb64(encoded); require(b64(chunk)==encoded and 0<len(chunk)<=CHUNK and (i==n-1 or len(chunk)==CHUNK) and i*CHUNK+len(chunk)<=LIMIT,'Invalid forward chunk')
        if self.tag is None: self.tag,self.total=tag,n
        require((self.tag,self.total)==(tag,n),'Different forward; reset before switching')
        if i in self.parts: require(self.parts[i]==chunk,'Conflicting duplicate forward frame')
        else: self.parts[i]=chunk
        return len(self.parts),self.total
    @property
    def complete(self): return self.total>0 and len(self.parts)==self.total
    def finish(self):
        require(self.complete,'Forward incomplete'); raw=b''.join(self.parts[i] for i in range(self.total))
        require(0<len(raw)<=LIMIT and sha(raw)==self.tag,'Forward transport digest mismatch'); return raw
