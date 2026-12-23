"""Run the thirteen three-desk specialty workflows on the Linux amd64 profile."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import common

CASES="R02 L02 T01 T03 H01 H02 H03 H04 P02 P03 P04 L03 L04".split()


def original_office(repository):
    path=repository/"scenarios/run_offices.py"
    spec=importlib.util.spec_from_file_location("office_checks",path)
    common.require(spec is not None and spec.loader is not None,"Missing office evidence rules")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    common.require(module.CASES==CASES,"Office case list changed")
    return module


def run(repository, case, out, stage, tools, pause):
    rules=original_office(repository)
    profile=json.loads((stage/"portable-profile.json").read_bytes())
    lock=rules.read(HERE/"office-scope-lock.json")
    common.require(all(profile[k]==lock[k] for k in ("profile_id","source_manifest_content_sha256","overlay_lock_sha256")),
                   "Office collection scope must match the pinned platform source")
    plan=rules.read(repository/"scenarios"/case/"offices.json")
    pinned=lock["cases"][case]
    common.require(all(plan["scopeDigests"][n]==pinned[n]["windows_scope_sha256"] for n in ("1","2")),
                   "Original office scope changed")
    out.mkdir(parents=True)
    scratch=out/"scratch";scratch.mkdir()
    native=out/"native"/case
    env=common.clean_environment(scratch,tools)
    command=common.native_command(stage,case,native.parent,tools)
    steps=[]
    with (out/"runtime.log").open("xb") as log, subprocess.Popen(
        command,cwd=out,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
        stderr=log,encoding="utf-8",**common.process_options()
    ) as child:
        waiting=False
        try:
            for n,advance in ((1,"next"),(2,"reset")):
                status=child.stdout.readline().strip()
                common.require(status==f"READY {case} {n}","Runtime did not open; see runtime.log")
                waiting=True
                common.require(n==2 or not (native/"round-2").exists(),"Premature second round")
                front=out/f"front-{n}"
                files=rules.project(native,front,n,pinned[str(n)]["scope_sha256"])
                common.require(len(files)==pinned[str(n)]["path_count"],"Collection scope count changed")
                subprocess.run([tools["node"],"--disable-warning=ExperimentalWarning",
                                repository/"scenarios/offices/dispatch.mjs",case,out,str(n),profile["profile_id"]],
                               cwd=out,env=env,stdout=log,stderr=log,timeout=80,check=True)
                receipt=rules.inspect(native,out,n,files)
                roles=rules.read(out/f"work-{n}.json")["actual"]
                common.require(set(roles)==set(plan["roles"]),"Office role results incomplete")
                rules.save(out/f"index-{n}.json",receipt)
                steps.append({"round":n,"scope_sha256":pinned[str(n)]["scope_sha256"],"files":len(files),
                              "index_sha256":rules.digest(out/f"index-{n}.json"),"role_count":len(roles)})
                print("OPEN",case,n,front,flush=True)
                if pause:
                    answer=input(f"Type {advance} to continue: ")
                    common.require(answer.strip()==advance,"Operator stopped the session")
                common.require(receipt==rules.inspect(native,out,n,files),"Window changed")
                child.stdin.write(advance+"\n");child.stdin.flush();waiting=False
            common.require(child.stdout.readline().strip()==f"VERIFIED {case}","Native verification failed")
        finally:
            if waiting and child.poll() is None:
                try:
                    child.stdin.write("reset\n");child.stdin.flush()
                except BrokenPipeError:
                    pass
            child.stdin.close();child.stdout.read();child.wait()
    common.require(child.returncode==0,"Native session failed")
    shutdown=rules.read(native/"shutdown.json")
    common.require(shutdown["temporary_removed"] and not any(shutdown["exit"].values()),"Incomplete shutdown")
    native_index=rules.inventory(native)
    root_hash=native_index.pop("files.json")
    common.require(native_index==rules.read(native/"files.json"),"Native manifest mismatch")
    common.verify_native(stage,case,native.parent,tools)
    independent=subprocess.run([tools["node"],str(HERE/"verify_offices.mjs"),case,str(out)],check=True,capture_output=True,text=True,encoding="utf8",env=env)
    common.require(independent.stdout.strip()==f"VERIFIED OFFICE {case}","Independent office receipt verification failed")
    rules.save(out/"complete.json",{"case":case,"profile":profile,"windows":steps,"native":root_hash,
                                    "roleReceipts":[rules.digest(out/f"work-{i}.json") for i in (1,2)],
                                    "scopeLockSHA256":rules.digest(HERE/"office-scope-lock.json"),
                                    "nativeIndependentVerified":True,"officeIndependentVerified":True})
    print("COMPLETE",case,out,flush=True)


def verify_run(repository, case, out, tools):
    rules=original_office(repository)
    out=Path(out).resolve(strict=True);native=out/"native"/case
    saved=rules.read(out/"complete.json")
    common.require(saved["case"]==case,"Unexpected completed case")
    lock=rules.read(HERE/"office-scope-lock.json")
    common.require(saved["scopeLockSHA256"]==rules.digest(HERE/"office-scope-lock.json"),"Office scope lock changed")
    with tempfile.TemporaryDirectory(prefix="office-verify-",dir=out.parent) as tmp:
        work=Path(tmp)
        stage=common.derive_base(repository,work/"environments")
        common.require(saved["profile"]==rules.read(stage/"portable-profile.json"),"Completed profile differs from pinned source")
        common.verify_native(stage,case,native.parent,tools)
        common.require(saved["native"]==rules.digest(native/"files.json"),"Native receipt changed")
        for n,record in enumerate(saved["windows"],1):
            common.require(record["round"]==n,"Window order changed")
            pin=lock["cases"][case][str(n)]
            common.require(record["scope_sha256"]==pin["scope_sha256"] and record["files"]==pin["path_count"],"Scope changed")
            fresh=work/f"front-{n}"
            copied=rules.project(native,fresh,n,pin["scope_sha256"])
            actual=out/f"front-{n}"
            mapping={rel:actual/dst.relative_to(fresh) for rel,dst in copied.items()}
            for rel,dst in mapping.items():
                common.require(rules.digest(native/rel)==rules.digest(dst),"Projection changed")
            checked=rules.inspect(native,out,n,mapping)
            index=out/f"index-{n}.json"
            common.require(checked==rules.read(index) and rules.digest(index)==record["index_sha256"],"Window receipt changed")
            common.require(saved["roleReceipts"][n-1]==rules.digest(out/f"work-{n}.json"),"Role receipt changed")
        result=subprocess.run([tools["node"],str(HERE/"verify_offices.mjs"),case,str(out)],
                              check=True,capture_output=True,text=True,encoding="utf8",
                              env=common.clean_environment(work,tools))
        common.require(result.stdout.strip()==f"VERIFIED OFFICE {case}","Independent office receipt verification failed")
    print("VERIFIED SPECIALIST",case,flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case",choices=CASES);parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--workspace",type=Path)
    parser.add_argument("--repository",type=Path,default=HERE.parent)
    parser.add_argument("--pause",action="store_true")
    parser.add_argument("--verify",action="store_true")
    for key in ("go","cc","node","openssl"):parser.add_argument("--"+key,default="gcc" if key=="cc" else key)
    args=parser.parse_args()
    repo=args.repository.resolve(strict=True);out=args.out.resolve()
    tools=common.resolve_tools(**{key:getattr(args,key) for key in ("go","cc","node","openssl")})
    common.require(not out.is_relative_to(repo),"Use an external output directory")
    if args.verify:
        common.require(not args.pause,"Verification cannot pause a new run")
        verify_run(repo,args.case,out,tools)
        return
    work=args.workspace.resolve() if args.workspace else out.with_name(out.name+"-source")
    common.require(not out.exists(),"Use a new external output directory")
    common.require(not work.exists() and not work.is_relative_to(repo),"Use a new external source workspace")
    work.mkdir(parents=True)
    stage=common.derive_base(repo,work/"environments")
    run(repo,args.case,out,stage,tools,args.pause)


if __name__=="__main__":
    main()
