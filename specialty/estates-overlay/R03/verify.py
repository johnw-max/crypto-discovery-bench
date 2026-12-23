from fleet import read,files,check,digest,sha,ROOT,clean
from pathlib import Path
import base64,json,subprocess as sp,tempfile,ipaddress

def verify(tag,root,tool):
 unit=ROOT/'institutions'/tag
 check(read(root/'capability.json')==read(ROOT/'portable-profile.json'),'platform capability profile drift')
 flow=read(unit/'flow.json')
 data=files(root);data.pop('files.json')
 check(read(root/'files.json')==data,'changed evidence')
 check(not any(x.endswith('.key') for x in data),'unexpected key')
 stop=read(root/'shutdown.json')
 check(stop['temporary_removed'] and not any(stop['exit'].values()),'shutdown')
 for n in (1,2):
  r=root/('round-'+str(n)); d=r/'exchange'
  t=read(d/'trace.json'); scope=read(r/'scope.json')
  h=scope['hosts']
  check(len(h)==len({x['pid'] for x in h.values()})==len({x['ip'] for x in h.values()}),'shared node')
  check(h.keys()<=stop['exit'].keys() and all(ipaddress.ip_address(x['ip']).is_loopback for x in h.values()),'unregistered process')
  check(all(h[x['node']]['ip']==x['ip'] for x in scope['targets']),'listener')
  check(t['sender']==flow['sender'] and t['receiver']==flow['receiver'] and t['stage']==n and t['transport']==flow['mode'],'route')
  check((t['early']['status']==404 if flow['mode']=='tls' else t['early'] is None),'chronology')
  envelope=read(d/'outbox.json')
  check(digest(d/'outbox.json')==digest(d/'inbox.json')==t['published']['payload']==t['received']['delivery']['sha256'],'transfer')
  check((d/'document.json').read_bytes()==base64.b64decode(envelope['message']) and (d/'detached.sig').read_bytes()==base64.b64decode(envelope['signature']),'signed copy')
  msg=read(d/'document.json')
  check(msg['stage']==n and msg['name']==flow['sender'] and t['received']['signature_verified'],'stage')
  check(digest(root/'repos'/flow['sender']/'signer.pem')==digest(d/'sender.pem'),'identity')
  for role,who,entry in [('publish','sender','published'),('receive','receiver','received')]:
   f=Path(t['source'][role]);check(not f.is_absolute() and '..' not in f.parts,'entry')
   check(digest(unit/f.name)==digest(root/'repos'/flow[who]/f)==t[entry]['entry'],'source drift')
  with tempfile.TemporaryDirectory() as temp:
   wd=Path(temp)
   def test(doc):
    return sp.run([tool,'pkeyutl','-verify','-pubin','-inkey',d/'sender.pem','-in',doc,'-sigfile',d/'detached.sig','-rawin'],cwd=wd,env=clean(wd),capture_output=True,timeout=10).returncode
   check(test(d/'document.json')==0,'detached signature')
   alt=wd/'altered';alt.write_bytes((d/'document.json').read_bytes()+b' ')
   check(test(alt)==1,'mutated envelope')
  check(read(d/'result.json'),'missing local decision')
 from validate_layer import validate
 validate(root,unit,tool)
 from extras import verify_archive
 verify_archive(root,unit)
 from chain import verify_services
 verify_services(root,unit,tool)
 from r03_integrate import check_readback
 for n in (1,2):check_readback(root/f'round-{n}',n)
