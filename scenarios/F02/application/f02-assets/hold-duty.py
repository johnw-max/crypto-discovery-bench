"""Standby-only local slot holder. Closes only handles it created.
Windows deletes an O_TEMPORARY file object on last close, never by a path lookup.
"""
from pathlib import Path
import hashlib,json,sys,re,os
if os.name!='nt' or not hasattr(os,'O_TEMPORARY'):raise RuntimeError('Windows temporary handle required')
base=Path(sys.argv[1])
if base.name!='slots' or not base.is_absolute() or base.resolve(strict=True)!=base:raise ValueError('local slots')
def digest(b):return hashlib.sha256(b).hexdigest()
def send(x):print(json.dumps(x),flush=True)
runtime=dict(implementation=sys.implementation.name,version=sys.version.split()[0],
             image=Path(sys.executable).name,platform=sys.platform,program=digest(Path(__file__).read_bytes()))
handles={}
def release(keep=None):
    for name in tuple(handles):
        if name!=keep:
            fd,_=handles.pop(name)
            os.close(fd)
def reserve(network,token):
    if not re.fullmatch('[a-z][a-z0-9-]{0,63}',network):raise ValueError('channel')
    folder=base/network;slot=folder/'reservation'
    if folder.is_symlink() or folder.is_junction() or slot.is_symlink() or slot.is_junction():raise ValueError('indirect slot')
    data=token.encode('utf8')
    try:fd=os.open(slot,os.O_RDWR|os.O_BINARY|os.O_CREAT|os.O_EXCL|os.O_TEMPORARY)
    except (FileNotFoundError,PermissionError):return dict(operation='unobserved')
    except FileExistsError:
        try:
            with slot.open('rb') as reader:other=reader.read(4097)
        except OSError:return dict(operation='unobserved')
        if len(other)>4096:return dict(operation='unobserved')
        return dict(operation='occupied',sha=digest(other))
    handles[network]=(fd,digest(data))
    if os.write(fd,data)!=len(data):raise OSError('partial slot write')
    os.lseek(fd,0,0)
    if os.read(fd,len(data)+1)!=data:raise OSError('slot mismatch')
    return dict(operation='reserved',sha=digest(data))
try:
    for record in sys.stdin:
        msg=json.loads(record)
        if msg['op']=='reserve':
            if handles:raise RuntimeError('previous grant still live')
            send({key:reserve(key,value) for key,value in msg['claims'].items()})
        elif msg['op']=='retain':
            selected=msg['network']
            if selected is not None and selected not in handles:raise RuntimeError('no ticket for a slot not owned')
            release(selected)
            send(dict(owner=os.getpid(),held={k:h for k,(_,h) in handles.items()},runtime=runtime))
        elif msg['op']=='release':
            release()
            send(dict(owner=os.getpid(),held={}))
        else:raise ValueError('unknown request')
finally:
    release()
