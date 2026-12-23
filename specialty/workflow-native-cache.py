"""Optional trusted local Go compiler cache; no scenario output is reused."""
from pathlib import Path
import hashlib,sys,tempfile,os
stage,cache_arg=sys.argv[1:3]
args=sys.argv[3:]
stage=Path(stage).resolve(strict=True);cache=Path(cache_arg).resolve(strict=True)
assert cache.is_dir() and cache.name=='build'
out=Path(args[args.index('--out')+1]).resolve()
out.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(stage))
import launch,extras
from pathlib import Path
get=lambda k:Path(args[args.index('--'+k)+1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix='local-tools-',dir=out.parent) as t:
 local=Path(t);(local/'build').symlink_to(cache,target_is_directory=True)
 extras.prepare(local,get('go'),get('cc'),get('openssl'))
 sys.argv=[str(stage/'launch.py'),*args]
 launch.main((local,hashlib.sha256((local/'local.json').read_bytes()).hexdigest()))
