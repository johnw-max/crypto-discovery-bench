import os
os.environ.setdefault("BENCH_NODE_IMAGE","sha256:"+"a"*64)
os.environ.setdefault("BENCH_PYTHON_IMAGE","sha256:"+"b"*64)
os.environ.setdefault("BENCH_RUNTIME_IMAGE","sha256:"+"c"*64)
os.environ.setdefault("BENCH_RESERVE_GIB","8.8")
import pathlib, tempfile, runpy,sys,json,hashlib,shutil,subprocess,os
from pathlib import Path
src=Path(__file__).resolve().parent
root=Path(tempfile.mkdtemp(prefix='negative-',dir=None)).resolve()
for n in ('bridge','bridge/requests','bridge/sealed','sealed','receipts','source'):
 (root/n).mkdir(exist_ok=True)
shutil.copytree(src/'overlay',root/'source/overlay')
sys.argv=['negative',str(root)]
m=runpy.run_path(str(src/'host-controller.py'));g=m['Control'].verify.__globals__;g['PREFIX']=['mock-local-docker','--host','mock-local-fixture']
safe,stable,atomic,install=m['safe'],m['stable'],m['atomic'],m['install_role']; Control=m['Control']
results=[]
def reject(name,fn):
 try:fn()
 except (ValueError,OSError,IndexError,AssertionError):results.append(name)
 else:raise AssertionError('negative unexpectedly accepted '+name)
# no Docker invocation is permitted across unit negative tests
class ForbiddenEngineInvocation(BaseException):pass
engine_calls=[]
def no_engine(args):
 engine_calls.append(args)
 raise ForbiddenEngineInvocation('unexpected engine command')
g['cmd']=no_engine
for a in [['system','prune'],['container','rm','--force','foreign'],['container','inspect','foreign'],['image','inspect','wrong'],['network','create','--driver','host','x'],['volume','create','x'],['container','create','--name','untrusted']]:
 reject('command '+str(a),lambda a=a:Control().request(a))
# sentinel not overwritten by duplicate result or temp.
d=root/'bridge'/'requests'/'1'*1 if False else root/'bridge/requests'/('1'*32);d.mkdir()
f=d/'result.json';f.write_text('sentinel')
reject('duplicate result',lambda:atomic(f,{'x':1}));assert f.read_text()=='sentinel'
q=d/'unique.json';q.with_suffix('.tmp').write_text('sentinel-temp')
reject('duplicate temp',lambda:atomic(q,{'x':1}));assert q.with_suffix('.tmp').read_text()=='sentinel-temp' and not q.exists()
# role staging and static source pin copied out of shared bridge.
roles=g['ROLE']
def make(role,name):
 a=root/'bridge/sealed'/name;a.mkdir()
 uid,mount,program,files=roles[role]
 for fn in files:
  p=a/fn
  if fn=='role.json':p.write_text(json.dumps({'role':role,'uid':uid}))
  elif fn.endswith('.pem'):
   # input shape unit test only; not a real key, no claim of valid crypto
   import base64
   p.write_bytes(b'-----BEGIN PUBLIC KEY-----\n'+base64.b64encode(b'0'+b'1'*63)+b'\n-----END PUBLIC KEY-----\n')
  else:shutil.copyfile(g['pinned_role_source'](role,fn),p)
 return a,uid,files
role='n379';a,uid,files=make(role,'tamper-role');(a/'actor.mjs').write_bytes(b'tamper')
reject('static actor same filename wrong bytes',lambda:install(role,a.name,files,uid))
a,uid,files=make(role,'tuple-role');(a/'role.json').write_text(json.dumps({'role':'n381','uid':17381}))
reject('swapped role metadata',lambda:install(role,a.name,files,uid))
a,uid,files=make('underwriting-decision','private-role');(a/'signing-feed.pem').write_bytes(b'-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n')
reject('private PEM refused',lambda:install('underwriting-decision',a.name,files,uid))
# Unknown or excess create options with valid role source, before any engine call.
for i,x in enumerate(['--privileged','--publish=1:1','--network=host','--mount=type=bind,src=C:/,dst=/x']):
 role='n379'; name='f04-stage-01234567-0123-0123-0123-01234567890'+str(i)+'-n379'
 a,uid,files=make(role,name);c=Control();net='f04-link-'+name[len('f04-stage-'):-len('-n379')]
 c.owned['network'][net]='a'*64
 reject('extra create policy '+x,lambda c=c,name=name,x=x:c.create('container',['create','--name',name,x]))
# Reparse-path checks: create junction only inside isolated test directory, no deletion.
sent=root/'sentinel';sent.mkdir();(sent/'file.json').write_text('untouched')
link=root/'bridge/requests'/('2'*32)
powershell="New-Item -ItemType Junction -Path '"+str(link).replace("'","''")+"' -Target '"+str(sent).replace("'","''")+"' | Out-Null"
if os.name=='nt':
 p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',powershell],capture_output=True,text=True,errors='replace')
 assert p.returncode==0 and link.exists(),('junction creation not available',p.returncode,p.stderr)
else:link.symlink_to(sent,target_is_directory=True)
reject('request junction',lambda:safe(link,'dir'));reject('file through request junction',lambda:stable(link/'file.json'))
link2=root/'bridge/sealed'/'junction-role'
if os.name=='nt':
 p=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',"New-Item -ItemType Junction -Path '"+str(link2).replace("'","''")+"' -Target '"+str(sent).replace("'","''")+"' | Out-Null"],capture_output=True,text=True,errors='replace')
 assert p.returncode==0
else:link2.symlink_to(sent,target_is_directory=True)
reject('sealed staging junction',lambda:install('n379',link2.name,roles['n379'][3],17379))
assert (sent/'file.json').read_text()=='untouched'
d2=root/'bridge/requests'/('3'*32);d2.mkdir();(d2/'result.json').write_text('preexisting response');(d2/'request.json').write_text('["image","inspect","fake"]')
reject('preexisting response denies before engine',lambda:m['request_gate'](d2))
assert (d2/'result.json').read_text()=='preexisting response'
filelink=d2/'linked.bin'
try:
 os.symlink(sent/'file.json',filelink)
except OSError as exc:print('symlink direct test unavailable:',exc)
else:
 reject('stream file symlink',lambda:stable(filelink))
 req=root/'bridge/requests'/('4'*32);req.mkdir();os.symlink(sent/'file.json',req/'request.json')
 reject('request JSON symlink',lambda:m['request_gate'](req))
assert (sent/'file.json').read_text()=='untouched'
marker=root/'bridge/requests'/('5'*32);marker.mkdir()
m['exclusive_done'](marker,'out')
reject('duplicate stream done marker',lambda:m['exclusive_done'](marker,'out'))
try:os.symlink(sent/'file.json',marker/'err-done')
except OSError as exc:raise AssertionError('actual symlink marker test unavailable') from exc
reject('stream done marker symlink',lambda:m['exclusive_done'](marker,'err'))
assert (sent/'file.json').read_text()=='untouched'
positive_start=Control(); positive_start.owned['container']['f04-name']='a'*64
assert positive_start.start_args(['container','start','--attach','--interactive','f04-name'],'f04-name')[-1]=='a'*64
reject('unfixed start engine ID',lambda:Control().start_args(['container','start','--attach','--interactive','f04-name'],'f04-name') if False else (lambda c:(c.owned['container'].update({'f04-name':'f04-name'}),c.start_args(['container','start','--attach','--interactive','f04-name'],'f04-name')))(Control()))
# Pure admission test: reserve retained while prior actor pending; after readiness
# measured host free covers the next actor; below-floor input never allowed.
tick=[0.0]
pending=iter([1,0]);free_values=iter([9.307,9.22])
def sleep(dt):tick[0]+=dt
decision=m['actor_admission'](lambda:next(pending),lambda:next(free_values),lambda:tick[0],sleep)
assert decision['allowed'] and decision['pending']==0 and decision['required_gib']>9.13 and decision['wait_for_prior_actor_seconds']>0
decision=m['actor_admission'](lambda:1,lambda:8.79,lambda:tick[0],sleep)
assert not decision['allowed'] and decision['free_gib']<float(os.environ['BENCH_RESERVE_GIB'])
assert not engine_calls,engine_calls
# Mock response only for unit tests (not runtime), exact ID mismatch and unknown inspect errors.
class P:
 def __init__(self,rc,out='',err=''):self.returncode=rc;self.stdout=out;self.stderr=err
positive=[]
def mock_exact(args):
 positive.append(args)
 assert args==['image','inspect',m['IMAGE']]
 return P(0,'[{"Id":"'+m['IMAGE']+'"}]')
g['cmd']=mock_exact
assert Control().request(['image','inspect',m['IMAGE']])['code']==0 and positive==[['image','inspect',m['IMAGE']]]
g['cmd']=no_engine
c=Control();c.owned['container']['f04-role']='a'*64
c.inspect=lambda k,n:P(0,json.dumps([{'Id':'b'*64,'Name':'/f04-role','Config':{'Labels':{m['OWNER']:m['TOKEN']}}}]))
reject('same name wrong actual container ID',lambda:c.verify('container','f04-role'))
c.inspect=lambda k,n:P(1,err='permission denied')
reject('inspect ambiguous error not absent',lambda:c.verify('container','f04-role',True))
# Validate cleanup failures recorded instead of silently passing.
c.inspect=lambda k,n:P(1,err='permission denied')
reject('cleanup fail closed',c.cleanup)
receipt=json.loads((root/'receipts/final-cleanup.json').read_bytes());assert receipt['all_owned_absent'] is False
(root/'negative-unit-receipt.json').write_text(json.dumps({'status':'PASS','tests':results,'scope':'offline unit guards; mocked engine responses only for negative inspection/cleanup, no actual Docker'},indent=2))
print('negative tests',len(results),'PASS',root)
