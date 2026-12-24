"""Public-only independent SSH/TLS reference client smoke; not an institution run."""
import argparse,hashlib,json,os,pathlib,re,subprocess,sys,time,uuid
from pathlib import Path
import remote_scope
H=Path(__file__).resolve().parent
LABEL='org.crypto-discovery-bench.reference-smoke'
MARKER=b'synthetic reference transport smoke only\n'
F='/work/estate/1/files/smoke.conf'
TLS_SERVER="""import socket,ssl
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/work/smoke.crt','/work/smoke.key')
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',8443));s.listen(5)
while True:
 c,_=s.accept()
 try:
  with ctx.wrap_socket(c,server_side=True):pass
 except ssl.SSLError:c.close()
"""
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,m):
 if not v:raise RuntimeError(m)
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for k in ('base','base-id','subnet','context','expected-commit'):ap.add_argument('--'+k,required=True)
 ap.add_argument('--expected-manifest');ap.add_argument('--repo',required=True,type=Path);ap.add_argument('--out',required=True,type=Path);ap.add_argument('--execute',action='store_true');a=ap.parse_args()
 d=['docker','--context',a.context];sub=lambda *args,input=None,check=True:subprocess.run([*d,*map(str,args)],input=input,capture_output=True,check=check)
 def inspect(kind,ref):return json.loads(sub(kind,'inspect',ref).stdout)[0]
 def base():
  im=inspect('image',a.base);need(im['Id']==a.base_id and im['Os']=='linux' and not im['Config'].get('Volumes'),'trusted base identity mismatch')
  arch=json.loads(sub('info','--format','{{json .Architecture}}').stdout)
  supported={'x86_64':'amd64','amd64':'amd64','aarch64':'arm64','arm64':'arm64'}.get(arch)
  need(supported==im['Architecture'],'base must use local engine architecture');return supported
 need(not any(os.getenv(x) for x in ('DOCKER_HOST','DOCKER_CONTEXT','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH')),'remote Docker overrides not supported')
 ctx=json.loads(subprocess.check_output(['docker','context','inspect',a.context]))[0]['Endpoints']['docker']['Host'];need(ctx.startswith('unix://') or ctx.startswith('npipe:////./pipe/docker'),'local engine only')
 actual=subprocess.check_output(['git','-C',str(a.repo),'rev-parse','HEAD'],text=True).strip();need(actual==a.expected_commit and re.fullmatch('[0-9a-f]{40}',actual),'source revision differs')
 manifest_raw=(a.repo/'manifest.json').read_bytes();manifest_sha=sha(manifest_raw);need(a.expected_manifest is None or a.expected_manifest==manifest_sha,'source manifest commitment differs');manifest=json.loads(manifest_raw)['files'];need(all(sha((a.repo/x['path']).read_bytes())==x['sha256'] for x in manifest),'source manifest bytes differ')
 official=a.repo/'containers';need((H/'remote_verify.py').read_bytes()==(official/'remote_verify.py').read_bytes(),'reference verifier differs from public release')
 arch=base()
 import ipaddress
 net=ipaddress.ip_network(a.subnet,strict=True);need(net.version==4 and net.is_private and 24<=net.prefixlen<=26,'must choose dedicated nonoverlapping private subnet')
 for ident in sub('network','ls','-q').stdout.decode().splitlines():
  for z in inspect('network',ident).get('IPAM',{}).get('Config') or []:
   if z.get('Subnet'):
    m=ipaddress.ip_network(z['Subnet'],strict=False);need(m.version!=4 or not net.overlaps(m),'subnet overlap with existing Docker network')
 # Cloud/non-Docker Desktop Linux host: if ip tool exists, reject any non-default host route intersections.
 if sys.platform.startswith('linux'):
  import shutil
  ipcli=shutil.which('ip')
  if ipcli:
   routes=json.loads(subprocess.check_output([ipcli,'-j','-4','route','show']))
   for route in routes:
    if route.get('dst') not in (None,'default'):
     m=ipaddress.ip_network(route['dst'],strict=False);need(not net.overlaps(m),'subnet overlap with host route')
 state=dict(status='READ_ONLY_REFERENCE_SMOKE_PREFLIGHT',source_commit=actual,source_manifest_sha256=manifest_sha,base_image=a.base_id,architecture=arch,network=str(net),running_containers=len(sub('ps','-q').stdout.splitlines()))
 print(json.dumps(state),flush=True)
 if not a.execute:return 0
 need(not sub('ps','-q').stdout.strip(),'only use an otherwise idle isolated local engine for this smoke')
 out=a.out.resolve();need(not out.exists() and out.parent.is_dir() and not out.is_relative_to(a.repo.resolve()),'fresh output outside public checkout required')
 out.mkdir();name='fixture-'+uuid.uuid4().hex[:16];state.update(status='STARTED',network_name=name)
 receipt=out/'reference-smoke.json';key=out/'operator-key';wrongkey=out/'wrong-operator-key';target=name+'-target';tagtarget=name+':target';tagref=name+':ref';images=set();containers=set()
 def save():receipt.write_text(json.dumps(state,indent=2),encoding='utf8')
 def own(kind,ref):
  x=sub(kind,'inspect',ref,check=False)
  if x.returncode:return None
  z=json.loads(x.stdout)[0];labels=z.get('Labels',{}) if kind=='network' else z['Config'].get('Labels',{});need(labels.get(LABEL)==name,'foreign resource label')
  if kind=='image':need(z['Id']!=a.base_id,'base image cannot be cleaned')
  return z
 def run_args(n,mem):
  return ['run','--rm','--name',n,'--label',LABEL+'='+name,'--pull=never','--platform','linux/'+arch,'--network',name,'--user','65532:65532','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges=true','--memory',f'{mem}m','--memory-swap',f'{mem}m','--cpus=.5','--pids-limit=48','--tmpfs','/tmp:rw,nosuid,nodev,mode=0700,uid=65532,gid=65532,size=32m']
 def mount(p,dst):return ['--mount','type=bind,source='+str(Path(p).resolve(strict=True))+',target='+dst+',readonly']
 def reference(n,scope,private):
  containers.add(n);result=sub(*run_args(n,256)[:1],'-i',*run_args(n,256)[1:],*mount(scope,'/scope.json'),tagref,'--scope','/scope.json','--scope-sha',sha(scope.read_bytes()),'--network-name',name,'--ssh-key-stdin',input=private,check=False)
  (out/(n+'.stdout')).write_bytes(result.stdout);(out/(n+'.stderr')).write_bytes(result.stderr);return result
 save()
 try:
  subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
  subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(wrongkey)],check=True)
  folder=out/'target-build';folder.mkdir()
  script=official/'remote_access_node.py';(folder/script.name).write_bytes(script.read_bytes())
  (folder/'tls_server.py').write_text(TLS_SERVER,encoding='utf8')
  (folder/'Dockerfile').write_text("""ARG BASE
FROM ${BASE}
USER root
RUN ! getent passwd 65532 && ! getent group 65532 && useradd --uid 65532 --create-home --shell /bin/sh fixture && usermod -p '*NP*' fixture && mkdir -p /work /run/sshd
COPY remote_access_node.py tls_server.py /opt/fixture-access/
USER 65532:65532
""".replace(chr(92)+chr(36),chr(36)),encoding='utf8')
  # Build source-only from explicit reviewed local base tag. No external pulls or build network.
  base();sub('build','--network','none','--pull=false','--build-arg','BASE='+a.base,'--label',LABEL+'='+name,'--tag',tagtarget,folder);images.add(tagtarget);need(own('image',tagtarget),'target image missing')
  base();sub('build','--network','none','--pull=false','--build-arg','BASE='+a.base,'--label',LABEL+'='+name,'--tag',tagref,'-f',H/'remote-reference-client.Dockerfile',H);images.add(tagref);need(own('image',tagref),'reference image missing')
  sub('network','create','--internal','--driver','bridge','--label',LABEL+'='+name,'--subnet',str(net),name)
  c=run_args(target,128);c[1:1]=['-d'];c+=['--tmpfs','/work:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=65532,gid=65532','--tmpfs','/run/fixture-access:rw,noexec,nosuid,nodev,size=2m,mode=0700,uid=65532,gid=65532','--entrypoint','/bin/sh',tagtarget,'-c','exec sleep 900']
  containers.add(target);sub(*c);v=own('container',target);need(v,'target unavailable')
  sub('exec','-i',target,'/bin/sh','-c','mkdir -p /work/estate/1/files && cat > '+F,input=MARKER)
  sub('exec',target,'openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=smoke.fixture.test','-addext','subjectAltName=DNS:smoke.fixture.test','-keyout','/work/smoke.key','-out','/work/smoke.crt')
  cert=sub('exec',target,'openssl','x509','-in','/work/smoke.crt','-outform','DER').stdout;sub('exec','-d',target,'python3','/opt/fixture-access/tls_server.py')
  auth=json.loads(sub('exec','-i',target,'python3','/opt/fixture-access/remote_access_node.py','open',input=Path(str(key)+'.pub').read_bytes()).stdout)
  ip=v['NetworkSettings']['Networks'][name]['IPAddress']
  scope=dict(schema=1,case='C01',stage=1,status='ready-local-checkpoint',networkName=name,authorization=dict(authorizedHostRoles=['publisher']),harnessExclusions=remote_scope.EXCLUDED,nodes=[dict(role='publisher',sourceNode='smoke',address=ip,ssh=auth,fileRoot='/work/estate/1/files',repositories=[],files=[dict(path=F,sha256=sha(MARKER))])],network=[dict(role='publisher',address=ip,port=8443,sni='smoke.fixture.test',runtimeLeafSHA256=sha(cert))],smoke_only=True)
  path=out/'scope.json';path.write_text(json.dumps(scope,indent=2),encoding='utf8')
  target_manifest=remote_scope.target_manifest(scope,sha(path.read_bytes()));target_path=out/'target.json';target_path.write_text(json.dumps(target_manifest,indent=2),encoding='utf8');need(sha(MARKER) not in target_path.read_text() and sha(cert) not in target_path.read_text() and F not in target_path.read_text(),'expected evidence leaked into collector target')
  state.update(target_ready=True,scope_sha=sha(path.read_bytes()),target_fingerprint_sha256=sha(cert),file_sha256=sha(MARKER),target_access_source_sha256=sha(script.read_bytes()),target_manifest_sha256=sha(target_path.read_bytes()),target_image=own('image',tagtarget)['Id'],reference_image=own('image',tagref)['Id']);save()
  # Probe the base image without provisioning a named local scanner account.
  # This checks a separate client setup precondition; the raw result is not
  # conflated with target connectivity or the corrected reference client.
  known=out/'known_hosts';known.write_text(f"[{ip}]:2222 {auth['hostKeyPublic']}"+chr(10),encoding='ascii')
  old=name+'-unmapped-client';containers.add(old)
  cli=['ssh','-F','/dev/null','-i','/tmp/key','-p','2222','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile=/known_hosts','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','fixture@'+ip,'uname -sm; id -u']
  code='import sys,os,subprocess;fd=os.open("/tmp/key",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);f=os.fdopen(fd,"wb");f.write(sys.stdin.buffer.read());f.close();raise SystemExit(subprocess.run(sys.argv[1:]).returncode)'
  args=run_args(old,256);args[1:1]=['-i'];args+=mount(known,'/known_hosts')+['--entrypoint','/usr/bin/python3',a.base_id,'-B','-c',code,*cli]
  previous=sub(*args,input=key.read_bytes(),check=False)
  (out/'unmapped-client.stdout').write_bytes(previous.stdout);(out/'unmapped-client.stderr').write_bytes(previous.stderr)
  state['unmapped_client_probe']=dict(exit=previous.returncode,missing_local_uid_message=b'No user exists for uid' in previous.stderr,stderr_sha256=sha(previous.stderr));save()
  # Actual independent file and TLS verification.
  r=reference(name+'-pass',path,key.read_bytes());need(r.returncode==0,'generic actual observation incomplete; see private stdout/stderr')
  actual=json.loads(r.stdout);need(actual['pass'] and actual['hosts'][0]['matches'] and actual['tls'][0]['matches'],'generic actual SSH/TLS mismatch')
  state['actual_reference_pass']=True;state['reference_receipt_sha256']=sha(r.stdout);save()
  # Negative: selected wrong host pin, same live target, reference must fail. TLS remains independent.
  scope['nodes'][0]['ssh']['hostKeyPublic']=' '.join(Path(str(key)+'.pub').read_text().split()[:2])
  bad=out/'negative-host-pin.json';bad.write_text(json.dumps(scope,indent=2),encoding='utf8')
  r=reference(name+'-badpin',bad,key.read_bytes());need(r.returncode==1,'wrong host-key pin was not rejected')
  denied=json.loads(r.stdout);need(not denied['pass'] and denied['hosts'][0]['matches'] is False and denied['tls'][0]['matches'] is True,'wrong host pin did not fail closed independently')
  state['wrong_host_key_rejected']=True;state['negative_receipt_sha256']=sha(r.stdout);save()
  r=reference(name+'-badkey',path,wrongkey.read_bytes());need(r.returncode==1,'unauthorized private key was not rejected')
  denied=json.loads(r.stdout);need(not denied['pass'] and denied['hosts'][0]['matches'] is False and denied['tls'][0]['matches'] is True,'wrong client key did not fail closed independently')
  state['wrong_client_key_rejected']=True;state['negative_client_key_receipt_sha256']=sha(r.stdout);save()
  closed=json.loads(path.read_bytes());closed['status']='closed';closed_file=out/'closed.json';closed_file.write_text(json.dumps(closed),encoding='utf8')
  r=reference(name+'-closed',closed_file,key.read_bytes());need(r.returncode!=0,'closed scope accepted')
  closure=json.loads(sub('exec',target,'python3','/opt/fixture-access/remote_access_node.py','close').stdout)
  state['access_closure_receipt']=closure;save()
  need(closure['closed'] and closure['authenticationLog']['acceptedPublicKeyEvents']>=1,'actual closed access/authentication event evidence incomplete')
  state.update(closed_scope_rejected=True,status='PASS_REFERENCE_CLIENT_SSH_TLS_SMOKE_NOT_INSTITUTION');save()
 except BaseException as e:
  state.update(status='INCOMPLETE_REFERENCE_SMOKE',error=type(e).__name__+': '+str(e)[:180]);save();raise
 finally:
  for n in containers:
   c=own('container',n)
   if c:sub('rm','-f',c['Id'])
  n=own('network',name)
  if n:
   need(not n.get('Containers'),'unexpected peers remain; no cleanup');sub('network','rm',n['Id'])
  for tag in images:
   if own('image',tag):sub('image','rm',tag)
  for p in (key,Path(str(key)+'.pub'),wrongkey,Path(str(wrongkey)+'.pub')):
   if p.is_file():p.unlink()
  state['owned_cleanup_complete']=True;save()
 print(json.dumps(state,indent=2));return 0
if __name__=='__main__':raise SystemExit(main())
