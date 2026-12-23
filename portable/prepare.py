"""Derive a Linux x64 execution profile from the single authoritative benchmark source.
Construction is fail-closed: every original and replacement byte is checked.
No installation, download, repository write or scan is performed here.
"""
from pathlib import Path, PurePosixPath
import argparse, hashlib, json, shutil, sys
HERE=Path(__file__).resolve().parent
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def require(cond,msg):
    if not cond:raise ValueError(msg)
def inventory(root):
    result={}
    for p in sorted(root.rglob('*')):
        require(not p.is_symlink(),f"symlink forbidden: {p.relative_to(root)}")
        if p.is_file() and p!=root/'manifest.json':result[p.relative_to(root).as_posix()]=sha(p)
    return result
def read_lock():return json.loads((HERE/'overlay-lock.json').read_text(encoding='utf8'))
def derive(repository, target):
    """Create a new independent environments tree outside the original repository."""
    lock=read_lock(); source=(Path(repository).resolve()/'environments').resolve(strict=True)
    require(source.is_dir(),'missing environments root')
    target=Path(target).resolve()
    require(not target.exists() and not target.is_relative_to(source.parent),'use a new isolated workspace outside the original repository')
    indexed=json.loads((source/'manifest.json').read_text(encoding='utf8'))
    content_hash=hashlib.sha256(json.dumps(indexed,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    require(content_hash==lock['source_manifest_content_sha256'],'benchmark environment version changed; review the platform overlay first')
    require(inventory(source)==indexed,'source manifest mismatch')
    overlay=HERE/'overlay'
    require(inventory(overlay)=={rel:row['after_sha256'] for rel,row in lock['files'].items()},'overlay inventory mismatch')
    for rel,row in lock['files'].items():
        rp=PurePosixPath(rel)
        require(not rp.is_absolute() and '..' not in rp.parts and str(rp)==rel,'unsafe overlay path')
        require(sha(source/rel)==row['before_sha256'],'original platform adapter drift: '+rel)
    shutil.copytree(source,target)
    for rel,row in lock['files'].items():
        shutil.copy2(overlay/rel,target/rel)
        require(sha(target/rel)==row['after_sha256'],'replacement verification failed')
    profile={
      'schema':1,'profile_id':lock['platform_profile'],
      'source_environment_commit':lock['source_environment_commit'],
      'source_manifest_content_sha256':lock['source_manifest_content_sha256'],
      'overlay_lock_sha256':sha(HERE/'overlay-lock.json'),
      'native':{'os':'linux','arch':'amd64','executable':'ELF','dynamic_library':'ELF-SO','loader':'dlopen/dlsym','journal':'OpenSSL EVP SHA-384 if specified','go_binary_sha256':lock['go_binary_sha256'],'cc_binary_sha256':lock['gcc_binary_sha256']},
      'static_release':{'os':'windows','arch':'amd64','executable':'PE generated for designated distribution rounds; NOT executed'},
      'not_covered':['Windows native execution / Windows DLL / CNG observations','Native macOS/arm64 execution and host-specific Docker compatibility (validated separately from scenario evidence)','separate financial multi-container workflows','product discovery accuracy and AI behavior'],
      'fixed_assessment':'independent read only assessment corpus; unchanged; platform-specific execution claims do not transfer'
    }
    (target/'portable-profile.json').write_text(json.dumps(profile,indent=2,sort_keys=True)+'\n',encoding='utf8')
    (target/'manifest.json').write_text(json.dumps(inventory(target),indent=2,sort_keys=True)+'\n',encoding='utf8')
    return target
def main():
    p=argparse.ArgumentParser();p.add_argument('--repository',type=Path,default=HERE.parent);p.add_argument('--stage',required=True,type=Path);a=p.parse_args()
    out=derive(a.repository,a.stage);print(out)
if __name__=='__main__':main()
