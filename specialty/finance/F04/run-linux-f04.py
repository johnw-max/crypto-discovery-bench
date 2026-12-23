"""Run isolated Linux F04 freshly against strict host bridges and verify after shutdown."""
import sys,pathlib,runpy,shutil,hashlib,json,os,subprocess
from pathlib import Path
base=Path('/work'); repo=Path('/opt/benchmark'); inputs=Path('/pilot'); stage=base/'finance-stage'; session=base/'observations';out=session/'native'
sys.path.insert(0,str(inputs))
from runtime_preflight import check_runtime
check_runtime(repo)
p=repo/'portable/prepare.py'; g=runpy.run_path(str(p)); g['derive'](repo,stage)
sup=inputs/'overlay'
for f in sorted(sup.rglob('*')):
 if f.is_file():
  assert not f.is_symlink(); t=stage/f.relative_to(sup);t.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,t)
profile=json.loads((stage/'portable-profile.json').read_bytes())
profile['profile_id']='linux-amd64-finance-F04'
profile['finance_specialty']={'case':'F04','transport':'typed host RPC to local Docker CLI; no engine socket','fixture_subnet_selection':'original declared pool; conflict fails without topology discovery','overlay_files':{f.relative_to(sup).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(sup.rglob('*')) if f.is_file()}}
profile['not_covered']=[x for x in profile['not_covered'] if x!='separate financial multi-container workflows']
profile['not_covered'].append('Other finance-specific multi-container workflows and untested host platforms')
(stage/'portable-profile.json').write_text(json.dumps(profile,sort_keys=True,indent=2)+'\n',encoding='utf8')
(stage/'manifest.json').write_text(json.dumps(g['inventory'](stage),sort_keys=True,indent=2)+'\n',encoding='utf8')
proxy=base/'docker-proxy';proxy.write_bytes((inputs/'docker-proxy.py').read_bytes().removeprefix(b'\xef\xbb\xbf'));proxy.chmod(0o700)
env=dict(os.environ)
env.update(BENCH_DOCKER=str(proxy),BENCH_PIPE='f04-host-rpc',BENCH_IMAGE=os.environ["BENCH_NODE_IMAGE"])
cmd=[sys.executable,'-I','-B','-X','utf8',str(stage/'launch.py'),'start','F04','--out',str(out),'--node','/opt/node/bin/node','--go','/opt/go/bin/go','--cc','/usr/bin/gcc','--openssl','/usr/bin/openssl','--jobs','1']
receipt={'status':'INCOMPLETE','profile_sha256':hashlib.sha256((stage/'portable-profile.json').read_bytes()).hexdigest(),'manifest_sha256':hashlib.sha256((stage/'manifest.json').read_bytes()).hexdigest(),'steps':[]}
root=Path('/bridge')
try:
 with subprocess.Popen(cmd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=sys.stderr,text=True,encoding='utf8') as child:
  for n,advance in [(1,'next'),(2,'reset')]:
   l=child.stdout.readline().strip();print(l,flush=True);assert l==f'READY F04 {n}',l
   receipt['steps'].append(l)
   proj=runpy.run_path(str(repo/'scenarios/F04/run.py'))
   front=session/f'front-{n}';record=proj['project'](out/'F04',front,n)
   proj['save'](session/f'index-{n}.json',record)
   window=runpy.run_path(str(repo/'scenarios/window.py'))
   for level in ('technical','forms'):
    index=window['index'](session,'F04',n,level)
    file=session/f'window-{n}-{level}.json'
    file.write_text(json.dumps(index,sort_keys=True,indent=2)+'\n',encoding='utf8')
    receipt['steps'].append({'window':n,'level':level,'sha256':hashlib.sha256(file.read_bytes()).hexdigest()})
   assert proj['inventory'](front)==record['files']
   child.stdin.write(advance+'\n');child.stdin.flush()
  l=child.stdout.readline().strip();print(l,flush=True);assert l=='VERIFIED F04'
  child.stdin.close();assert child.wait()==0
 v=cmd.copy();v[v.index('start')]='verify'
 result=subprocess.run(v,env=env,check=True,capture_output=True,text=True);print(result.stdout,flush=True);assert result.stdout.strip()=='VERIFIED F04'
 receipt['steps']+=['VERIFIED F04','INDEPENDENT VERIFY F04']
 receipt['status']='PASS'
finally:
 (root/'runtime-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2),encoding='utf8')
