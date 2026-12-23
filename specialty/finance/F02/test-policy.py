import os
os.environ.setdefault("BENCH_NODE_IMAGE","sha256:"+"a"*64)
os.environ.setdefault("BENCH_PYTHON_IMAGE","sha256:"+"b"*64)
os.environ.setdefault("BENCH_RESERVE_GIB","8.8")
"""Local static typed policy regression. Never creates a Docker client."""
import runpy, pathlib, copy, json
p=pathlib.Path(__file__).resolve().parent
g=runpy.run_path(str(p/'host-controller.py')); policy=g['run_policy']
node,python=g['NODE'],g['PYTHON']; net='f02-live-'+'1'*32
def detached(role):
 n=net+'-'+role;kind='reconcile' if role=='task' else role;uid,image,_=g['ROLES'][kind]
 a=['run','-d','--name',n]
 if role=='clearing':a+=['--network-alias','clearing']
 a+=['--label','bench.clearing='+net,'--network',net,'--user',f'{uid}:{uid}','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','32','--memory','96m','--cpus','0.35','--tmpfs','/tmp:size=8m,mode=1777','--mount',f'type=bind,source=/bridge/sealed/{n},target=/stage,readonly','--pull','never']
 if role=='clearing':a += [python,'python','-I','-B','/stage/app.py','/stage/ca.pem','/stage/role.pem','/stage/test.key','/stage/envelope.json','a'*64,'clearing']
 elif role=='workshop':a += [python,'python','-I','-B','/stage/app.py','8443','/stage/ca.pem','/stage/role.pem','/stage/test.key','/tmp/received.json','workshop']
 else:a += ['--entrypoint','node',node,'/stage/app.mjs']
 return a
def offline(kind):
 n='f02-'+kind+'-'+'2'*32;uid=21004 if kind=='custody' else 21006;mem=192 if kind=='custody' else 128
 return ['run','--name',n,'--label','bench.f02='+n,'--pull=never','--rm','-i','--network=none','--log-driver=none','--user',f'{uid}:{uid}','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=48','--cpus=0.5',f'--memory={mem}m','--workdir=/stage','--mount',f'type=bind,source=/bridge/sealed/{n},target=/stage,readonly','--entrypoint','node',node,'/stage/'+('wallet-custody.mjs' if kind=='custody' else 'return-agent.mjs')]
commands=[detached(x) for x in ('clearing','workshop','reconcile','task')]+[offline(x) for x in ('custody','inbox')]
r2=detached('clearing');r2.insert(-1,'b'*64);commands.append(r2)
for cmd in commands:assert policy(cmd)
bad=[]
for cmd in commands:
 bad.append(cmd+['--privileged'])
 bad.append([x.replace('readonly','rw') if x.startswith('type=bind') else x for x in cmd])
 bad.append([x.replace('sha256:','sha256:0') if x.startswith('sha256:') else x for x in cmd])
 bad.append([x.replace('/bridge/sealed/','/etc/') if x.startswith('type=bind') else x for x in cmd])
 bad.append(cmd[:-1]+['/bin/sh'])
 bad.append([x.replace('bench.clearing=','anything=') if 'bench.clearing=' in x else x.replace('bench.f02=','anything=') for x in cmd])
for cmd in bad:
 try:policy(cmd)
 except (ValueError,IndexError):pass
 else:raise AssertionError('bad command accepted')
print(json.dumps(dict(status='PASS_STATIC_ONLY',accepted=len(commands),rejected=len(bad),docker_calls=0)))
