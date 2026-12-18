import json,sys
from pathlib import Path
r=json.loads(Path(sys.argv[1]).read_bytes()); policy=json.loads(Path(sys.argv[2]).read_bytes())
if policy['side']!='green' or r['cents']<=0 or not isinstance(r['id'],str):raise ValueError('invalid request')
print(json.dumps(dict(side='green',request=r,forward=policy['active'] is True,outcome='forwarded' if policy['active'] else 'not_active')))
