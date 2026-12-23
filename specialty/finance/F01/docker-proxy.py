#!/usr/local/bin/python3
"""F01 worker transport. Only typed local role requests, no engine socket."""
import json,os,sys,time,threading,uuid,shutil,re
from pathlib import Path
root=Path('/bridge');args=sys.argv[1:]
def need(ok):
 if not ok:raise ValueError('invalid F01 bridge request')
def atomic(p,b):
 need(p.parent.resolve()==p.parent and not p.exists() and not p.is_symlink())
 t=p.with_suffix(".tmp");need(not t.exists() and not t.is_symlink())
 with t.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 # rename replaces only the destination directory entry, never follows a link.
 need(not p.exists() and not p.is_symlink());os.replace(t,p)
def local(path,existing=True):
 p=Path(path);need(p.is_absolute() and p.resolve()==p and p.is_relative_to('/work'))
 if existing:need(p.exists() and not p.is_symlink())
 return p
need(len(args)>=4 and args[:2]==['--host','f01-host-rpc']);args=args[2:]
outpath=None;rid=uuid.uuid4().hex
if args[0]=='run':
 name=args[args.index('--name')+1];need(re.fullmatch(r'f01-[a-z0-9\-]+',name))
 binds=[(i,x) for i,x in enumerate(args) if x.startswith('type=bind,')]
 need(len(binds)<=1)
 if binds:
  i,x=binds[0]
  key='source' if x.startswith('type=bind,source=') else 'src';sep='target' if key=='source' else 'dst'
  src,tail=x[len('type=bind,'+key+'='):].split(','+sep+'=',1)
  p=local(src);need(p.is_dir() and p.name in ('n498','n129','source','cache','origin','audit'))
  parent=root/"sealed";need(parent.resolve()==parent and parent.is_dir());role_dir=parent/name;role_dir.mkdir();target=role_dir/p.name;target.mkdir()
  for f in p.iterdir():
   need(f.is_file() and f.resolve()==f and f.stat().st_size<=2*1024*1024)
   with (target/f.name).open("xb") as out:out.write(f.read_bytes())
  args[i]=f'type=bind,{key}=/bridge/sealed/{name}/{p.name},{sep}='+tail
elif args[0]=='import':
 need(len(args)==5 and args[1:3]==['--platform','linux/amd64']);p=local(args[3]);need(p.is_file() and p.stat().st_size<32*1024*1024)
 target=root/'imports'/(rid+'.tar');need(target.parent.resolve()==target.parent)
 with target.open("xb") as f:f.write(p.read_bytes())
 args[3]='/bridge/imports/'+target.name
elif args[0]=='cp':
 need(len(args)==3);outpath=local(args[2],False);need(not outpath.exists() and outpath.parent.is_dir())
 args[2]='/bridge/readback/'+rid+'.bin'
need((root/'requests').resolve()==root/'requests');d=root/'requests'/rid;d.mkdir()
interactive=args[:2]==['run','-i']
if args[:2]==['exec','-i']:
 raw=sys.stdin.buffer.read(1048577);need(len(raw)<=1048576);atomic(d/'stdin.bin',raw)
atomic(d/'request.json',json.dumps(args).encode())
result=d/'result.json'
if interactive:
 def write():
  for i,b in enumerate(iter(sys.stdin.buffer.readline,b'')):
   need(len(b)<=1048576);atomic(d/f'in-{i:08d}.bin',b)
  with (d/"eof").open("xb"):pass
 threading.Thread(target=write,daemon=True).start()
 idx={'out':0,'err':0}
 while True:
  for kind,stream in [('out',sys.stdout.buffer),('err',sys.stderr.buffer)]:
   while (p:=d/f'{kind}-{idx[kind]:08d}.bin').exists():
    try:b=p.read_bytes()
    except (FileNotFoundError,PermissionError):break
    stream.write(b);stream.flush();idx[kind]+=1
  if result.exists():
   data=json.loads(result.read_bytes())
   if 'err' in data:sys.stderr.write(data['err'])
   sys.exit(data['code'])
  time.sleep(.02)
else:
 until=time.monotonic()+90
 while not result.exists() and time.monotonic()<until:time.sleep(.02)
 need(result.exists());data=json.loads(result.read_bytes())
 if data['code']==0 and outpath:
  p=root/'readback'/(rid+'.bin');need(p.is_file() and p.resolve()==p)
  with outpath.open("xb") as f:f.write(p.read_bytes())
 sys.stdout.write(data['out']);sys.stderr.write(data['err']);sys.exit(data['code'])