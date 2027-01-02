"""A real Windows pseudo console (ConPTY) through ctypes, with a small screen model. Nothing to install."""
import ctypes as C, re, subprocess, threading, time
from ctypes import wintypes as W
k=C.WinDLL('kernel32',use_last_error=True)
class COORD(C.Structure): _fields_=[('X',C.c_short),('Y',C.c_short)]
class SI(C.Structure):
    _fields_=[('cb',W.DWORD),('r',W.LPWSTR),('d',W.LPWSTR),('t',W.LPWSTR)]+[(f'i{n}',W.DWORD) for n in range(8)]+[('sw',W.WORD),('cr',W.WORD),('lr',C.c_void_p),('hi',W.HANDLE),('ho',W.HANDLE),('he',W.HANDLE)]
class SIX(C.Structure): _fields_=[('s',SI),('al',C.c_void_p)]
class PI(C.Structure): _fields_=[('p',W.HANDLE),('t',W.HANDLE),('pid',W.DWORD),('tid',W.DWORD)]
k.CreatePseudoConsole.argtypes=[COORD,W.HANDLE,W.HANDLE,W.DWORD,C.POINTER(C.c_void_p)]; k.CreatePseudoConsole.restype=C.c_long
k.ClosePseudoConsole.argtypes=[C.c_void_p]; k.ClosePseudoConsole.restype=None
k.InitializeProcThreadAttributeList.argtypes=[C.c_void_p,W.DWORD,W.DWORD,C.POINTER(C.c_size_t)]
k.UpdateProcThreadAttribute.argtypes=[C.c_void_p,W.DWORD,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_void_p]
k.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.c_void_p,C.POINTER(PI)]
k.WriteFile.argtypes=[W.HANDLE,C.c_char_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]; k.ReadFile.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]
k.CreatePipe.argtypes=[C.POINTER(W.HANDLE),C.POINTER(W.HANDLE),C.c_void_p,W.DWORD]
k.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD]; k.GetExitCodeProcess.argtypes=[W.HANDLE,C.POINTER(W.DWORD)]; k.TerminateProcess.argtypes=[W.HANDLE,W.UINT]
SEQ=re.compile(r'\x1b\[([?>=]?)([\d;:]*)[ !$]?([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[PX^_].*?\x1b\\|\x1b[()][0-9A-Za-z]|\x1b[78=>McDEH]',re.S)
class Terminal:
    def __init__(s,cmd,cols=120,rows=36):
        ir,iw,or_,ow=(W.HANDLE() for _ in range(4))
        assert k.CreatePipe(ir,iw,None,0) and k.CreatePipe(or_,ow,None,0)
        s.pc=C.c_void_p(); hr=k.CreatePseudoConsole(COORD(cols,rows),ir,ow,0,C.byref(s.pc)); assert hr==0,hex(hr&0xffffffff)
        n=C.c_size_t(); k.InitializeProcThreadAttributeList(None,1,0,C.byref(n)); s.buf=C.create_string_buffer(n.value)
        assert k.InitializeProcThreadAttributeList(s.buf,1,0,C.byref(n))
        assert k.UpdateProcThreadAttribute(s.buf,0,0x20016,s.pc,C.sizeof(C.c_void_p),None,None)
        si=SIX(); si.s.cb=C.sizeof(SIX); si.s.i7=0x100; si.al=C.cast(s.buf,C.c_void_p); s.pi=PI()
        if not k.CreateProcessW(None,C.create_unicode_buffer(cmd),None,None,False,0x80000,None,None,C.byref(si),C.byref(s.pi)): raise C.WinError(C.get_last_error())
        s.iw,s.or_=iw,or_; s.cols,s.rows=cols,rows; s.grid=[[' ']*cols for _ in range(rows)]; s.x=s.y=0; s.raw=''; s.pend=''; s.last=time.time(); s.lock=threading.Lock()
        threading.Thread(target=s._read,daemon=True).start()
    def _read(s):
        import codecs; dec=codecs.getincrementaldecoder('utf-8')('replace'); b=C.create_string_buffer(65536); n=W.DWORD()
        while k.ReadFile(s.or_,b,65536,C.byref(n),None) and n.value:
            with s.lock: t=dec.decode(b.raw[:n.value]); s.raw+=t; s.last=time.time(); s._feed(t)
    def _nl(s):
        s.y+=1
        if s.y>=s.rows: s.grid.pop(0); s.grid.append([' ']*s.cols); s.y=s.rows-1
    def _feed(s,t):
        t=s.pend+t; s.pend=''; i=0
        while i<len(t):
            c=t[i]
            if c=='\x1b':
                m=SEQ.match(t,i)
                if not m:
                    if len(t)-i<400: s.pend=t[i:]; return
                    i+=1; continue
                i=m.end()
                if m[3] and not m[1]:
                    p=[int(q) if q.isdigit() else 0 for q in re.split('[;:]',m[2])]; a=max(1,p[0]); f=m[3]
                    if f in 'Hf': s.y=min(s.rows-1,a-1); s.x=min(s.cols-1,max(1,p[1] if len(p)>1 else 1)-1)
                    elif f=='A': s.y=max(0,s.y-a)
                    elif f=='B': s.y=min(s.rows-1,s.y+a)
                    elif f=='C': s.x=min(s.cols-1,s.x+a)
                    elif f=='D': s.x=max(0,s.x-a)
                    elif f=='G': s.x=min(s.cols-1,a-1)
                    elif f=='d': s.y=min(s.rows-1,a-1)
                    elif f=='X':
                        for q in range(s.x,min(s.cols,s.x+a)): s.grid[s.y][q]=' '
                    elif f=='K':
                        for q in (range(s.x,s.cols) if p[0]==0 else range(0,s.x+1) if p[0]==1 else range(s.cols)): s.grid[s.y][q]=' '
                    elif f=='J':
                        if p[0]==2: s.grid=[[' ']*s.cols for _ in range(s.rows)]
                        elif p[0]==0:
                            s.grid[s.y][s.x:]=[' ']*(s.cols-s.x)
                            for q in range(s.y+1,s.rows): s.grid[q]=[' ']*s.cols
                continue
            if c=='\r': s.x=0
            elif c=='\n': s._nl()
            elif c=='\b': s.x=max(0,s.x-1)
            elif c>=' ':
                if s.x>=s.cols: s.x=0; s._nl()
                s.grid[s.y][s.x]=c; s.x+=1
            i+=1
    def screen(s):
        with s.lock: return '\n'.join(''.join(r).rstrip() for r in s.grid).strip('\n')
    def write(s,t):
        b=t.encode(); n=W.DWORD(); assert k.WriteFile(s.iw,b,len(b),C.byref(n),None)
    def type(s,t,delay=.04):
        for c in t: s.write(c); time.sleep(delay)
    def wait(s,pat,timeout):
        end=time.time()+timeout
        while time.time()<end:
            if re.search(pat,s.screen()): return True
            time.sleep(.2)
        return False
    def quiet(s,secs,timeout):
        end=time.time()+timeout
        while time.time()<end:
            if time.time()-s.last>=secs: return True
            time.sleep(.2)
        return False
    def exited(s,ms=0): return k.WaitForSingleObject(s.pi.p,ms)==0
    def code(s):
        n=W.DWORD(); k.GetExitCodeProcess(s.pi.p,C.byref(n)); return n.value
    def close(s):
        if not s.exited(3000): k.TerminateProcess(s.pi.p,1)
        k.ClosePseudoConsole(s.pc)
