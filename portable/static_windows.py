"""Build genuine Windows binary specimens for STATIC collection, never execute them on Linux."""
from pathlib import Path
import argparse, hashlib, json, os, shutil, struct, subprocess, sys, tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from prepare import read_lock, inventory, sha, require
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repository',type=Path,default=HERE.parent);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--go',type=Path,required=True);p.add_argument('--zig',type=Path,required=True)
    p.add_argument('--objdump',default='objdump')
    a=p.parse_args();source=(a.repository.resolve()/'environments').resolve(strict=True);out=a.out.resolve()
    require(not out.exists() and not out.is_relative_to(a.repository.resolve()),'fresh output outside source required')
    lock=read_lock();spec=json.loads((HERE/'static-lock.json').read_text())
    mapping=json.loads((source/'manifest.json').read_text())
    require(inventory(source)==mapping,'environment source integrity invalid')
    content=hashlib.sha256(json.dumps(mapping,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    require(content==lock['source_manifest_content_sha256'],'source environment version differs')
    go=a.go.resolve(strict=True);zig=a.zig.resolve(strict=True)
    require(sha(go)==lock['go_binary_sha256'] and sha(zig)==spec['zig_binary_sha256'],'unexpected static sample toolchain')
    objdump=shutil.which(a.objdump);require(objdump is not None,'objdump is required for export verification')
    for name,digest in spec['sources'].items():require(sha(source/name)==digest,'Windows source drift '+name)
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='static-windows-',dir=out.parent) as t:
        tmp=Path(t)
        env={'PATH':'/usr/bin:/bin','HOME':str(tmp),'TMPDIR':str(tmp),'GOMAXPROCS':'2','GOENV':'off','GOWORK':'off','GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','CGO_ENABLED':'0','GOOS':'windows','GOARCH':'amd64','GOFLAGS':'-p=2','GOCACHE':str(tmp/'gocache'),'ZIG_GLOBAL_CACHE_DIR':str(tmp/'zig-global'),'ZIG_LOCAL_CACHE_DIR':str(tmp/'zig-local')}
        def run(*args):subprocess.run(args,cwd=tmp,env=env,check=True,stdin=subprocess.DEVNULL)
        run(go,'build','-trimpath','-buildvcs=false','-o',out/'bench-client.exe',source/'binaries/kit/client.go')
        for v in (1,2):run(zig,'cc','-target','x86_64-windows-gnu','-shared','-O2',f'-DBENCH_VERSION={v}',source/'binaries/kit/engine.c','-o',out/f'bench-engine-v{v}.dll')
        run(zig,'cc','-target','x86_64-windows-gnu','-O2','-g0',source/'journal.c','-lbcrypt','-o',out/'journal.exe')
    artifacts={}
    for name in ('bench-client.exe','bench-engine-v1.dll','bench-engine-v2.dll','journal.exe'):
        f=out/name;b=f.read_bytes();require(len(b)>64 and b[:2]==b'MZ','not a DOS/PE header')
        pos=struct.unpack_from('<I',b,60)[0];require(pos+24<=len(b) and b[pos:pos+4]==b'PE\0\0','invalid PE header')
        machine=struct.unpack_from('<H',b,pos+4)[0];flags=struct.unpack_from('<H',b,pos+22)[0]
        is_dll=f.suffix=='.dll';require(machine==0x8664 and bool(flags&0x2000)==is_dll,'incorrect PE role or architecture')
        row={'kind':'PE-DLL' if is_dll else 'PE-EXE','machine':'amd64','sha256':sha(f),'size':len(b),'executed':False}
        if is_dll:
            listing=subprocess.check_output([objdump,'-p',str(f)],text=True,errors='replace')
            require('bench_apply' in listing and 'bench_version' in listing,'missing native DLL exports')
            row['verified_exports']=['bench_apply','bench_version']
        artifacts[name]=row
    result={'profile':'windows-amd64-static-only','source_commit':lock['source_environment_commit'],'source_environment_manifest_content_sha256':content,'source_hashes':spec['sources'],'go_binary_sha256':sha(go),'zig_binary_sha256':sha(zig),'artifacts':artifacts,'coverage':'Static PE metadata and export validation only. No Windows process or native DLL / CNG execution on Linux.'}
    (out/'static-pe-receipt.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print('four Windows PE specimens built and verified for static inspection only')
if __name__=='__main__':main()
