"""Fresh Linux F02 run. Verifies original supplier source, role receipts and both collection windows."""
import hashlib,json,os,runpy,shutil,subprocess,sys
from pathlib import Path
base=Path('/work');repo=Path('/opt/benchmark');inputs=Path('/pilot');stage=base/'finance-stage';out=base/'observations';bridge=Path('/bridge')
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
def need(x,msg):
 if not x:raise RuntimeError(msg)
def save(p,x):p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n',encoding='utf8')
def read(p):return json.loads(p.read_bytes())
sys.path.insert(0,str(inputs))
from runtime_preflight import check_runtime
def main():
 check_runtime(repo)
 pins=read(inputs/'source-lock.json')
 for rel,pin in pins['files'].items():
  if rel not in ('host-controller.py','supervise.py','local_engine.py'):need(sha(inputs/rel)==pin,'candidate source mismatch '+rel)
 need(sha(repo/'environments/manifest.json')==pins['base_manifest_sha256'],'base manifest drift')
 need(sha(repo/'portable/overlay-lock.json')==pins['portable_overlay_sha256'],'portable overlay drift')
 g=runpy.run_path(str(repo/'portable/prepare.py'));g['derive'](repo,stage)
 sup=inputs/'overlay'
 for f in sorted(sup.rglob('*')):
  if f.is_file():
   need(not f.is_symlink(),'linked source')
   t=stage/f.relative_to(sup);t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t)
 # Build the exact published supplier algorithms for this native Linux profile.
 go=Path('/opt/go/bin/go');need(sha(go)=='d9a2fa19c7ef8b57f420012c21f49f235c46f08a68c12077d9c753dbb6ccdc34','compiler hash')
 scratch=base/'supplier-build';scratch.mkdir()
 env={'PATH':'/opt/go/bin:/usr/bin:/bin','HOME':str(scratch),'GOCACHE':str(scratch/'cache'),'GOPATH':str(scratch/'gopath'),'TMPDIR':str(scratch),'GOOS':'linux','GOARCH':'amd64','GOAMD64':'v1','GOMAXPROCS':'2','CGO_ENABLED':'0','GOTOOLCHAIN':'local','GO111MODULE':'on','GOWORK':'off','GOENV':'off','GOPROXY':'off','GOSUMDB':'off','GOTELEMETRY':'off'}
 version=subprocess.run([go,'version'],env=env,check=True,text=True,capture_output=True).stdout.strip();need(version=='go version go1.26.8 linux/amd64','Go version')
 bom={}
 for name,pin in {'capture-export':'e67e91ae61b311c1d9f3f07a52cd480b8d77f52dc75a74e4758c9ab2e69d72aa','partner-normalizer':'81963bc4420561f3c817a7c33db418b8d86ef89119eff4f02fbcb838c303168a'}.items():
  raw=(repo/'scenarios/suppliers'/name/'main.go').read_bytes().replace(b'\r\n',b'\n');need(hashlib.sha256(raw).hexdigest()==pin,'supplier input drift')
  local=scratch/name;local.mkdir();(local/'main.go').write_bytes(raw)
  dest=stage/'f02-assets'/(name+'.elf')
  subprocess.run([go,'build','-trimpath','-buildvcs=false','-ldflags=-s -w','-o',dest,'main.go'],cwd=local,env=env,check=True,timeout=240)
  hdr=dest.read_bytes()[:20];need(hdr[:6]==b'\x7fELF\x02\x01' and hdr[18:20]==b'\x3e\x00','not native amd64 ELF')
  dest.chmod(0o700);bom[name]=dict(source_sha256_lf=pin,sha256=sha(dest),file=dest.name,compiler=version)
 save(base/'supplier-bom.json',bom)
 profile=read(stage/'portable-profile.json');profile['profile_id']='linux-amd64-f02-finance'
 profile['finance_specialty']=dict(case='F02',transport='typed local host carrier, no daemon socket',overlay_files={f.relative_to(sup).as_posix():sha(f) for f in sorted(sup.rglob('*')) if f.is_file()},supplier_bom=bom)
 profile['not_covered']=[x for x in profile['not_covered'] if x!='separate financial multi-container workflows']+['Other finance specialist workflows and untested host platforms']
 save(stage/'portable-profile.json',profile);save(stage/'manifest.json',g['inventory'](stage))
 proxy=base/'docker-proxy';proxy.write_bytes((inputs/'docker-proxy.py').read_bytes().removeprefix(b'\xef\xbb\xbf'));proxy.chmod(0o700)
 checkroot=base/'index-check';(checkroot/'scenarios').mkdir(parents=True)
 shutil.copyfile(repo/'scenarios/window.py',checkroot/'scenarios/window.py')
 m=read(repo/'manifest.json');assert all(any(row['path']=='specialty/finance/F02/overlay/'+f.relative_to(sup).as_posix() and row['sha256']==sha(f) for row in m['files']) for f in sup.rglob('*') if f.is_file())
 save(checkroot/'manifest.json',m);window=runpy.run_path(str(checkroot/'scenarios/window.py'))
 cmd=[sys.executable,'-I','-B','-X','utf8',str(stage/'launch.py'),'start','F02','--out',str(out),'--node','/opt/node/bin/node','--go',str(go),'--cc','/usr/bin/gcc','--openssl','/usr/bin/openssl','--jobs','1']
 receipt=dict(status='INCOMPLETE',profile_sha256=sha(stage/'portable-profile.json'),manifest_sha256=sha(stage/'manifest.json'),supplier_bom_sha256=sha(base/'supplier-bom.json'),steps=[])
 try:
  with subprocess.Popen(cmd,env=os.environ.copy(),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=sys.stderr,text=True,encoding='utf8') as child:
   for n,advance in [(1,'next'),(2,'reset')]:
    line=child.stdout.readline().strip();print(line,flush=True);need(line==f'READY F02 {n}',line)
    receipt['steps'].append(line)
    for level in ('technical','forms'):
     index=window['index'](base,'F02',n,level);file=base/f'window-{n}-{level}.json';save(file,index)
     receipt['steps'].append(dict(window=n,level=level,sha256=sha(file)))
    child.stdin.write(advance+'\n');child.stdin.flush()
   line=child.stdout.readline().strip();print(line,flush=True);need(line=='VERIFIED F02',line);child.stdin.close();need(child.wait()==0,'runner failed')
  v=cmd.copy();v[v.index('start')]='verify';result=subprocess.run(v,check=True,capture_output=True,text=True);print(result.stdout,flush=True);need(result.stdout.strip()=='VERIFIED F02','independent verify')
  for n in (1,2):
   for level in ('technical','forms'):
    need(window['index'](base,'F02',n,level)==read(base/f'window-{n}-{level}.json'),'window changed after shutdown')
  receipt['steps']+=['VERIFIED F02','INDEPENDENT VERIFY F02','4 WINDOW READBACKS'];receipt['status']='PASS'
 finally:save(bridge/'runtime-receipt.json',receipt)
if __name__=='__main__':main()
