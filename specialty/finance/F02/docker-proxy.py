#!/usr/local/bin/python3
"""Linux client for F02 bounded host transport; receives only actual host outputs."""
import json,os,sys,time,threading,uuid,shutil,re
from pathlib import Path
root=Path('/bridge');args=sys.argv[1:]
def need(ok):
 if not ok:raise ValueError('invalid F02 carrier request')
def atomic(p,b):
 t=p.with_suffix('.tmp');need(not p.exists() and not p.is_symlink())
 with t.open('xb') as f:f.write(b)
 os.link(t,p);t.unlink()
need(len(args)>=4 and args[:2]==['--host','f02-host-rpc'])
args=args[2:]
if args[:1]==['run']:
 name=args[3] if args[1]=='-d' else args[2];need(bool(re.fullmatch(r'f02-(?:live-[a-f0-9]{32}-(?:clearing|workshop|reconcile|task)|(?:custody|inbox)-[a-f0-9]{32})',name)))
 binds=[(i,x) for i,x in enumerate(args) if x.startswith('type=bind,source=')];need(len(binds)==1)
 i,x=binds[0]; src,tail=x[len('type=bind,source='):].split(',target=',1)
 p=Path(src);need(p.is_absolute() and p.resolve()==p and p.is_dir() and p.is_relative_to('/work') and not p.is_symlink())
 target=root/'sealed'/name;target.mkdir()
 for f in p.iterdir():
  need(f.is_file() and not f.is_symlink() and f.resolve()==f and f.stat().st_size<=1048576)
  shutil.copyfile(f,target/f.name)
 args[i]='type=bind,source=/bridge/sealed/'+name+',target='+tail
d=root/'requests'/uuid.uuid4().hex;d.mkdir();atomic(d/'request.json',json.dumps(args).encode())
result=d/'result.json'
if args[:2]==['run','--name']:
 def write():
  for i,b in enumerate(iter(sys.stdin.buffer.readline,b'')):
   need(len(b)<=1048576);atomic(d/f'in-{i:08d}.bin',b)
  with (d/'eof').open('xb'):pass
 threading.Thread(target=write,daemon=True).start()
 idx={'out':0,'err':0}
 while True:
  for kind,stream in [('out',sys.stdout.buffer),('err',sys.stderr.buffer)]:
   while (p:=d/f'{kind}-{idx[kind]:08d}.bin').exists():
    try:b=p.read_bytes()
    except (FileNotFoundError,PermissionError):break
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
