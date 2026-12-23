#!/usr/local/bin/python3
"""Linux client for F04 bounded host transport; receives only actual host outputs."""
import json,os,sys,time,threading,uuid,shutil,re
from pathlib import Path
root=Path('/bridge');args=sys.argv[1:]
def need(ok):
 if not ok:raise ValueError('invalid F04 carrier request')
def atomic(p,b):
 t=p.with_suffix('.tmp');t.write_bytes(b);os.replace(t,p)
need(len(args)>=6 and args[0]=='--config' and args[2]=='--host' and args[3]=='f04-host-rpc')
args=args[4:]
if args[:2]==['container','create']:
 name=args[3];need(bool(re.fullmatch(r'f04-[a-z0-9-]+',name)))
 binds=[(i,x) for i,x in enumerate(args) if x.startswith('type=bind,src=')];need(len(binds)==1)
 i,x=binds[0]; src,tail=x[len('type=bind,src='):].split(',dst=',1)
 p=Path(src);need(p.is_absolute() and p.resolve()==p and p.is_dir() and p.is_relative_to('/work') and not p.is_symlink())
 target=root/'sealed'/name;target.mkdir()
 for f in p.iterdir():
  need(f.is_file() and not f.is_symlink() and f.resolve()==f and f.stat().st_size<=1048576)
  shutil.copyfile(f,target/f.name)
 args[i]='type=bind,src=/bridge/sealed/'+name+',dst='+tail
d=root/'requests'/uuid.uuid4().hex;d.mkdir();atomic(d/'request.json',json.dumps(args).encode())
result=d/'result.json'
if args[:2]==['container','start']:
 def write():
  for i,b in enumerate(iter(sys.stdin.buffer.readline,b'')):
   need(len(b)<=1048576);atomic(d/f'in-{i:08d}.bin',b)
  (d/'eof').touch()
 threading.Thread(target=write,daemon=True).start()
 idx={'out':0,'err':0}
 while True:
  for kind,stream in [('out',sys.stdout.buffer),('err',sys.stderr.buffer)]:
   while (p:=d/f'{kind}-{idx[kind]:08d}.bin').exists():
    try:b=p.read_bytes()
    except (FileNotFoundError,PermissionError):break
    if not b.endswith(b'\n'):break
    stream.write(b); stream.flush();idx[kind]+=1
  if result.exists():
   data=json.loads(result.read_bytes())
   if 'err' in data:sys.stderr.write(data['err'])
   sys.exit(data['code'])
  time.sleep(.02)
else:
 until=time.monotonic()+35
 while not result.exists() and time.monotonic()<until:time.sleep(.02)
 need(result.exists());data=json.loads(result.read_bytes())
 sys.stdout.write(data['out']);sys.stderr.write(data['err']);sys.exit(data['code'])
