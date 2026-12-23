"""Run a trusted finance specialist from the host with a local Linux engine."""
import argparse,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/"finance"))
from admission import run
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation",choices=("accept",))
    p.add_argument("case",choices=("F01","F02","F03","F04"))
    p.add_argument("--out",required=True,type=Path)
    p.add_argument("--runtime-image",required=True)
    p.add_argument("--node-image",required=True)
    p.add_argument("--python-image")
    p.add_argument("--reserve-gib",type=float,default=2.0,help="Memory to leave free on the host, in GiB (minimum 2)")
    a=p.parse_args()
    try:return run(a.case,a.out,a.runtime_image,a.node_image,a.python_image,a.reserve_gib)
    except (ValueError,OSError) as e:p.error(str(e))
if __name__=="__main__":sys.exit(main())
