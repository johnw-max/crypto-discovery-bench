"""Route an institution's additional workflow through the common Linux interface."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
GROUPS = {
    "offices": "R02 L02 T01 T03 H01 H02 H03 H04 P02 P03 P04 L03 L04".split(),
    "services": "C02 C03 C04 P01 R04 T04".split(),
    "workflows": "M01 M02 M03 M04 R01 L01".split(),
    "estates": "C01 T02 R03".split(),
}
FINANCE = "F01 F02 F03 F04".split()
ROUTE={case:family for family,cases in GROUPS.items() for case in cases}
assert len(ROUTE)==28 and set(ROUTE).isdisjoint(FINANCE)


def main():
    if len(sys.argv)>2 and sys.argv[2] in FINANCE:
        if sys.argv[1]!="accept":
            sys.exit("Finance specialist supports accept only: it includes two rounds and independent verification. Interactive start and standalone verify are not offered.")
        if not (HERE/"finance"/sys.argv[2]/"source-lock.json").is_file():
            sys.exit("Finance case profile unavailable.")
        return subprocess.run([sys.executable,"-I","-B",str(HERE/"finance.py"),*sys.argv[1:]],check=False).returncode
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("list","accept","start","verify"))
    parser.add_argument("case",nargs="?",choices=sorted([*ROUTE,*FINANCE]))
    parser.add_argument("--out",type=Path,help="isolated case output directory")
    parser.add_argument("--workspace",type=Path,help="private derived source workspace for office runs")
    for key in ("go","cc","node","openssl"):
        parser.add_argument("--"+key,default="gcc" if key=="cc" else key)
    args=parser.parse_args()
    if args.operation=="list":
        if args.case or args.out or args.workspace:parser.error("list does not require case or output")
        for c,f in sorted(ROUTE.items()):
            state="available" if (HERE/(f+".py")).is_file() else "adapter unavailable"
            print(c,f,state)
        for c in FINANCE:print(c,"finance","host accept (local trusted Linux engine)" if (HERE/"finance"/c/"source-lock.json").is_file() else "profile unavailable")
        return 0
    if args.case in FINANCE:
        parser.error("This finance specialist workflow uses the separate native-toolchain and local Linux container instructions; its base institution is available through the normal accept/start/verify commands.")
    if not args.case or not args.out:parser.error("Choose an institution and --out")
    family=ROUTE[args.case]
    adapter=HERE/(family+".py")
    if not adapter.is_file():parser.error("The selected specialist adapter is not included")
    command=[sys.executable,"-I","-B",str(adapter)]
    if family=="estates":
        command += [args.operation,args.case]
    else:
        command += [args.case]
        if args.operation=="start":command.append("--pause")
        elif args.operation=="verify":command.append("--verify")
    command += ["--out",str(args.out)]
    if args.workspace is not None:
        if family=="offices" and args.operation!="verify":
            command += ["--workspace",str(args.workspace)]
        else:
            parser.error("--workspace applies only to a new office specialist execution; other adapters keep their source alongside their output")
    for key in ("go","cc","node","openssl"):
        command += ["--"+key,getattr(args,key)]
    return subprocess.run(command,check=False).returncode


if __name__=="__main__":
    sys.exit(main())
