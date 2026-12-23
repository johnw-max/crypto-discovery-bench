"""Independent Linux execution entry. Use the original environments runner for Windows."""
import argparse, os, platform, subprocess, sys, tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from prepare import derive
def main():
    if len(sys.argv)>1 and sys.argv[1]=="specialist":
        entry=HERE.parent/"specialty/dispatch.py"
        if not entry.is_file():
            sys.exit("Specialist workflow adapters are not included in this distribution.")
        return subprocess.run([sys.executable,"-I","-B",str(entry),*sys.argv[2:]],check=False).returncode
    p=argparse.ArgumentParser(epilog="Additional workflow exercises: specialist <list|accept|start|verify> [CASE].")
    p.add_argument('operation',choices=['list','accept','start','verify']);p.add_argument('case',nargs='?',default='all')
    p.add_argument('--repository',type=Path,default=HERE.parent)
    p.add_argument('--out',type=Path);p.add_argument('--workspace',type=Path)
    p.add_argument('--go',default='go');p.add_argument('--cc',default='gcc')
    p.add_argument('--node',default='node');p.add_argument('--openssl',default='openssl')
    p.add_argument('--jobs',type=int,choices=range(1,5),default=1)
    a=p.parse_args()
    if sys.platform!='linux' or platform.machine() not in ('x86_64','amd64'):
        p.error('The benchmark runtime requires Linux amd64. Use a compatible Linux amd64 container on other host operating systems; native macOS or arm64 execution is not supported by this runtime.')
    if a.operation!='list' and a.out is None:p.error('--out is required')
    if a.out and a.out.resolve().is_relative_to(a.repository.resolve()):p.error('use an output directory outside the source repository')
    w=a.workspace.resolve() if a.workspace else (a.out.resolve().parent if a.out else Path(tempfile.gettempdir()))
    if w.is_relative_to(a.repository.resolve()):p.error('use a workspace outside the source repository')
    w.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='qz-linux-profile-',dir=w) as temp:
        stage=derive(a.repository,Path(temp)/'environments')
        cmd=[sys.executable,'-I','-B','-X','utf8',str(stage/'launch.py'),a.operation,a.case,
             '--go',a.go,'--cc',a.cc,'--node',a.node,'--openssl',a.openssl,'--jobs',str(a.jobs)]
        if a.out:cmd+=['--out',str(a.out.resolve())]
        return subprocess.run(cmd,check=False).returncode
if __name__=='__main__':sys.exit(main())
