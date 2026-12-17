from fleet import read,check,sha,digest,clean
from pathlib import Path
import hashlib,subprocess as sp,tempfile,ssl
def validate(root,unit,tool):
 cfg=read(unit/'plant.json');flow=read(unit/'flow.json')
 build={k['name']:k for k in read(root/'build.json')}
 check(cfg['utility']+'.exe' in build and build[cfg['utility']+'.exe']['source']==digest(unit/'main.go'),'origin')
 with tempfile.TemporaryDirectory() as tmp:
  tmp=Path(tmp)
  for n in (1,2):
   phase=root/('round-'+str(n));ex=phase/'exchange';o=phase/'technical';step=cfg['history'][n-1]
   trace=read(o/'trace.json');a=read(o/'attestation.json');index=o/'index.json'
   check(a['input']==digest(ex/'document.json') and a['digest']==hashlib.sha384(index.read_bytes()).hexdigest(),'unbound index')
   check(trace['result']['index']==digest(index) and trace['result']['native_sha256']==build[cfg['utility']+'.exe']['sha256'],'receipt')
   check(trace['result']['worker']==read(phase/'scope.json')['hosts'][flow['receiver']]['pid'],'worker')
   check(trace['delivery']==('file' if flow['mode']=='file' else 'handoff' if step['via'] else 'dispatch'),'service delivery')
   check(trace['credentials']['index']['cert']==sha(ssl.PEM_cert_to_DER_cert((o/'receipt.crt').read_text('ascii'))),'certificate binding')
   if cfg['journal']:check(trace['result']['native_digest']==a['digest'],'index discrepancy')
   expected={f for f,v in build.items() if v['target']=='windows' or n in cfg['distribution']}
   actual={x.name:digest(x) for x in (phase/'software').rglob('*') if x.is_file()}
   check(actual=={k:build[k]['sha256'] for k in expected},'native samples')
   def run(*cmd):
    return sp.run([tool,*cmd],cwd=tmp,env=clean(tmp),timeout=10,stdin=sp.DEVNULL,capture_output=True)
   pub=run('x509','-in',o/'receipt.crt','-pubkey','-noout')
   check(pub.returncode==0 and pub.stdout.strip().replace(b'\r',b'')==(o/'receipt.pem').read_bytes().strip().replace(b'\r',b''),'unbound public key')
   action=read(o/'operation.json')
   check(action['stage']==n and action['document']==digest(ex/'document.json') and action['signed_mail']==digest(ex/'outbox.json'),'round binding')
   check(action['parts']=={f.name:digest(f) for f in o.iterdir() if f.is_file() and f.name not in ('operation.sig','operation.json')},'operation evidence')
   check(run('dgst','-sha256','-verify',o/'receipt.pem','-signature',o/'operation.sig',o/'operation.json').returncode==0,'operation signature')
   if n==2:check(run('dgst','-sha256','-verify',o/'receipt.pem','-signature',o/'operation.sig',root/'round-1/technical/operation.json').returncode==1,'wrong operation accepted')
   calls=trace['result']['invocations']
   check({c['name'] for c in calls}=={k for k,x in build.items() if x['target']=='windows'},'executions')
   for call in calls:
    before,after=(index,o/'journal.out') if call['name']=='journal.exe' else (ex/'document.json',index)
    check(call['pid']!=call['parent']==trace['result']['worker'] and call['exit']==0 and call['start']<call['end'] and call['image']==build[call['name']]['sha256'] and call['input_sha256']==digest(before) and call['output_sha256']==digest(after),'operation provenance')
   if n==2 and cfg['history'][0]['via']!=step['via']:
    x=read(ex/'reload.json');pre=x['before'];post=x['after']
    check(pre['disk']==post['disk']==post['loaded']['sha']!=pre['loaded']['sha'] and pre['loaded']['pid']==post['loaded']['pid']==trace['result']['worker'],'reload')
    check({pre['observed']['status'],post['observed']['status']}=={200,404} and post['loaded']['via']==step['via'],'route contrast')
   cmd=['dgst','-sha256','-verify',o/'receipt.pem','-signature',o/'receipt.sig']
   check(run(*cmd,index).returncode==0,'index signature')
   alt=tmp/'other';alt.write_bytes(index.read_bytes()+b'\n')
   check(run(*cmd,alt).returncode==1,'altered index accepted')
