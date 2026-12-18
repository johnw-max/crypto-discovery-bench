import json,subprocess
from pathlib import Path
import hashlib,platform,runpy,sys
package=Path(sys.argv[1])
runtime=dict(python=platform.python_version(),python_implementation=platform.python_implementation(),
             digest_api='hashlib.sha256',sha256_runtime_provider=type(hashlib.sha256()).__module__,
             package_bytes=hashlib.sha256(package.read_bytes()).hexdigest())
print(json.dumps(runtime),file=sys.stderr)
runpy.run_path(str(package),run_name='__main__')
