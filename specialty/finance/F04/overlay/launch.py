"""Neutral, local-only simulation. Nothing is installed or downloaded."""
import argparse,sys,shutil,concurrent.futures,subprocess as sp
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fleet import ROOT,read,check,files,clean
from verify import verify
from build_local import compile_one
import tempfile,os,contextlib
def tool(t):
 p=Path(shutil.which(t) or t).resolve()
 check(p.is_file(),'provide executable path: '+t)
 return p
def main(build_session=None):
 check(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python -I -B')
 p=argparse.ArgumentParser()
 p.add_argument('op',choices=['list','accept','start','verify'])
 p.add_argument('tag',nargs='?',default='all')
 p.add_argument('--out',type=Path)
 p.add_argument('--node',default='node');p.add_argument('--openssl',default='openssl')
 p.add_argument('--go',default='go');p.add_argument('--cc',default='gcc')
 p.add_argument('--jobs',type=int,choices=range(1,5),default=2)
 a=p.parse_args()
 check(a.tag=='F04' and a.op in ('start','verify'),'use the F04 launcher')
 inventory=files(ROOT);inventory.pop('manifest.json')
 check(inventory==read(ROOT/'manifest.json'),'unverified kit')
 catalog=read(ROOT/'catalog.json')
 if a.op=='list':
  for k in catalog:print(k,read(ROOT/'institutions'/k/'flow.json')['relation'])
  return
 check(a.out and (a.tag in catalog or (a.tag=='all' and a.op!='start')),'choose institution and --out')
 out=a.out.resolve()
 check(not out.is_relative_to(ROOT),'use an external workspace')
 out.mkdir(exist_ok=True,parents=True)
 ssl=tool(a.openssl)
 node=None if a.op=='verify' else tool(a.node)
 def one(k):
  root=out/k
  check(not root.is_symlink() and root.resolve().parent==out,'case root')
  if a.op=='verify':
   verify(k,root,ssl);print('VERIFIED',k,flush=True);return
  check(not root.exists(),'use fresh output for '+k)
  u=ROOT/'institutions'/k
  package=compile_one(ROOT,u,[tool(a.go),tool(a.cc) if read(u/'plant.json')['journal'] else None],cache)
  import extras
  extras.attach(package)
  sp.run([sys.executable,'-I','-B','-X','utf8',ROOT/'runtime.py',a.op,k,root,ssl,node,package],env={**clean(out),**{name:os.environ[name] for name in ('BENCH_DOCKER','BENCH_PIPE','BENCH_IMAGE','BENCH_HOST_ROOT','BENCH_HOST_PLATFORM')},**{name:os.environ[name] for name in ('BENCH_F04_SUBNET',) if name in os.environ}},check=True)
 shared=build_session[0] if build_session else None
 if shared:
  folder=Path(shared).resolve()
  check(folder.parent==out.parent and folder.name.startswith('local-tools-') and folder.is_dir(),'temporary compiler directory')
 with (contextlib.nullcontext(shared) if shared else tempfile.TemporaryDirectory(prefix='local-tools-',dir=out)) as tmp:
  cache=Path(tmp)
  if a.op!='verify':
   import extras
   if not shared:extras.prepare(cache,tool(a.go),tool(a.cc),ssl)
   else:check(extras.digest(cache/'local.json')==build_session[1],'private session')
  if a.tag=='all':
   with concurrent.futures.ThreadPoolExecutor(a.jobs) as workers:
    list(workers.map(one,catalog))
  else:one(a.tag)
if __name__=='__main__':main()
