from pathlib import Path
import sys,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
from receive import receive
a,b=json.loads(sys.stdin.buffer.read())
print(json.dumps(receive(a,b),ensure_ascii=False,allow_nan=False))
