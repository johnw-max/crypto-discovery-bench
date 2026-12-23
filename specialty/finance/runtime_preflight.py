"""Verify image repository subset and runtime provenance before any specialist business operation."""
import hashlib,json,os,platform,sys
from pathlib import Path
def check_runtime(repo):
    assert sys.platform=="linux" and platform.machine()=="x86_64"
    m=repo/"manifest.json"; raw=m.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==os.environ["BENCH_MANIFEST_SHA256"],"Build the runtime from this exact checkout"
    records=json.loads(raw)["files"]
    for rec in records:
        rel=rec["path"]
        if rel.split("/")[0] not in {"environments","portable","scenarios","specialty"}:continue
        f=repo/rel
        assert f.resolve()==f and f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest()==rec["sha256"],"Runtime source differs: "+rel
    for name,pin in {"/opt/go/bin/go":"d9a2fa19c7ef8b57f420012c21f49f235c46f08a68c12077d9c753dbb6ccdc34","/usr/bin/gcc":"a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f"}.items():
        assert hashlib.sha256(Path(name).resolve(strict=True).read_bytes()).hexdigest()==pin,"Toolchain pin differs"
