"""Transport the two existing clients' messages to one local, networkless software custodian."""
import json,os,queue,re,subprocess,threading,uuid,time
from pathlib import Path
from f02_boundary import NODE,inspect_role,check_boundary,require,digest
from f02_container_native import docker

def local_env():
    return {k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','TEMP','TMP','SYSTEMDRIVE','PATHEXT'}}
def command(*args):
    return subprocess.run([*docker,*args],cwd=Path(__file__).resolve().parent,env=local_env(),
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),capture_output=True,check=True,timeout=25).stdout
def running_details(name,folder):
    data,=json.loads(command('inspect',name))
    require(data['Name']=='/'+name and data['Config']['Labels'].get('bench.f02')==name and
            data['State']['Running'] and data['State']['Status']=='running' and data['State']['Pid']>0 and
            not data.get('RestartCount') and data['Config'].get('Entrypoint')==['node'] and
            data['Config']['Cmd']==['/stage/wallet-custody.mjs'],'wrong software custodian')
    return inspect_role(data,'custody',folder,NODE,'none')
class Port:
    def __init__(self,args,cwd,env):
        self.proc=subprocess.Popen(args,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self.queue=queue.Queue()
        def receive():
            try:
                for data in self.proc.stdout:self.queue.put(data)
            finally:self.queue.put(None)
        self.thread=threading.Thread(target=receive,daemon=True);self.thread.start()
    def receive(self):
        raw=self.queue.get(timeout=35)
        require(raw and len(raw)<=32768,'missing or malformed wallet IPC')
        result=json.loads(raw)
        require(isinstance(result,dict) and result.get('kind')!='error','wallet role rejected exchange')
        return result
    def send(self,data):
        line=json.dumps(data,separators=(',',':')).encode()
        require(len(line)<32768,'wallet packet size')
        self.proc.stdin.write(line+b'\n');self.proc.stdin.flush()
        return self.receive()
    def close(self):
        try:
            try:self.proc.stdin.close()
            except OSError:pass
            try:self.proc.wait(timeout=12)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(timeout=6)
        finally:
            self.thread.join(timeout=3);self.proc.stdout.close()
        require(not self.thread.is_alive(),'wallet role still running')
        return self.proc.returncode

class Custody:
    def __init__(self,folder):
        self.folder=folder
        self.name='f02-custody-'+uuid.uuid4().hex
        info,=json.loads(command('image','inspect',NODE))
        require(info['Id']==NODE and info['Os']=='linux' and not info['Config'].get('Volumes'),'custodian image')
        require(folder.resolve()==folder and set(p.name for p in folder.iterdir())=={'wallet-custody.mjs','wallet-policy.json'},
            'only approved code and policy may be mounted')
        args=[*docker,'run','--name',self.name,'--label','bench.f02='+self.name,'--pull=never','--rm','-i',
            '--network=none','--log-driver=none','--user','21004:21004','--read-only','--cap-drop=ALL',
            '--security-opt=no-new-privileges','--pids-limit=48','--cpus=0.5','--memory=192m','--workdir=/stage',
            '--mount',f'type=bind,source={folder},target=/stage,readonly','--entrypoint','node',NODE,'/stage/wallet-custody.mjs']
        self.port=Port(args,folder,local_env())
        try:
            hello=self.port.receive()
            self.runtime=hello['runtime'];self.session=hello['session']
            require(hello['kind']=='ready' and self.runtime['platform']=='linux' and self.runtime['pid']==1 and
                self.runtime['euid']==self.runtime['egid']==21004,'unexpected effective identity')
            require(hello['files']=={p.name:digest(p) for p in folder.iterdir()},'wrong custodian application')
            self.boundary=running_details(self.name,folder)
            check_boundary(self.boundary,'custody',NODE)
        except BaseException:
            self.close()
            raise
    def drive(self,link,request,until):
        for _ in range(32):
            answer=self.port.send(dict(request,session=self.session))
            if answer['kind']==until:return answer
            require(answer['kind']=='route' and answer['role'] in ('issuer','consumer'),'unexpected client request')
            request=link.send(answer)
            require(request['kind']=='client' and request['role']==answer['role'],'client lane mismatch')
        raise ValueError('wallet operation limit exceeded')
    def checkpoint(self):
        require(running_details(self.name,self.folder)==self.boundary,'wallet container changed')
        return self.boundary
    def close(self):
        code=self.port.close()
        # Filter by this session's random ownership label; never target another run.
        for delay in (0,0.15,0.35,0.65):
            if delay:time.sleep(delay)
            leftover=command('ps','-aq','--no-trunc','--filter','label=bench.f02='+self.name).decode().strip()
            if not leftover:break
        if leftover:
            require(re.fullmatch('[0-9a-f]{64}',leftover),'ambiguous wallet cleanup')
            info,=json.loads(command('inspect',leftover))
            require(info['Name']=='/'+self.name and info['Config']['Labels'].get('bench.f02')==self.name and
                    info['Image']==NODE,'foreign wallet resource')
            # The nonzero path can only remove the test process owned by this session.
            require(code!=0,'successful run must auto-remove the software custodian')
            command('rm','-f',leftover)
            require(not command('ps','-aq','--filter','label=bench.f02='+self.name).strip(),'wallet cleanup')
        return code
