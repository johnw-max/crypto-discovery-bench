from pathlib import Path
import json,hashlib,subprocess as sp
HERE=Path(__file__).resolve().parent
def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
def sha(p):return digest(p.read_bytes())
def digest(b):return hashlib.sha256(b).hexdigest()
def get(p):return json.loads(p.read_bytes())
def require(ok,why):
 if not ok:raise ValueError(why)
def shell(cmd,cwd,env):return sp.run(cmd,cwd=cwd,env=env,capture_output=True,stdin=sp.DEVNULL,timeout=30,check=True)
