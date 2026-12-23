"""Linux amd64 specialty estates: preserve enhanced C01, T02 and R03 workflows."""
import argparse, hashlib, importlib.util, json, os, queue, shutil, signal
import subprocess, sys, tempfile, threading
from pathlib import Path, PurePosixPath
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import derive_base, native_command, clean_environment, process_options, verify_native, resolve_tools, require

ROOT = Path(__file__).resolve().parents[1]
CASES = ("C01", "T02", "R03")
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):
    return json.loads(path.read_bytes())
def write(path, data):
    with path.open("x", encoding="utf8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
def inv(root):
    out = {}
    for p in sorted(root.rglob("*")):
        require(not p.is_symlink(), "linked source")
        if p.is_file() and p != root / "manifest.json":
            out[p.relative_to(root).as_posix()] = sha(p)
    return out
def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def derive_estate(case, stage):
    """Derive canonical portable profile, then explicitly merge the pinned specialist source."""
    lock_file = ROOT / "specialty/estates-lock.json"
    lock = read(lock_file)
    require(case in CASES, "unsupported estate")
    rec = lock["cases"][case]
    base_lock_path = ROOT / "portable/overlay-lock.json"
    require(sha(base_lock_path) == lock["base_overlay_sha256"], "portable overlay changed")
    base_lock = read(base_lock_path)
    old = ROOT / "scenarios" / case
    for file, field in (("sources.json", "sources_sha256"), ("project.py", "projection_sha256"), ("ordinary-allow.json", "allow_sha256")):
        require(sha(old / file) == rec[field], "original specialist input changed: " + file)
    selected = read(old / "sources.json")
    overlay = ROOT / "specialty/estates-overlay" / case
    require(inv(overlay) == {**{k: v["merged_sha256"] for k,v in rec["merged"].items()},
                  "project.py":rec["linux_projection_sha256"],"ordinary-allow.json":rec["linux_allow_sha256"]},
            "specialist overlay inventory mismatch")
    # Strict native compose verifies all exact selected original source bytes.
    with tempfile.TemporaryDirectory(prefix="canonical-profile-", dir=stage.parent) as tmp:
        base = derive_base(ROOT, Path(tmp) / "environments")
        source = load(ROOT / "scenarios/run_estates.py", "native_estates_compose")
        stage.mkdir()
        env = source.compose(case, stage)
        require(inv(env) == selected, "specialist input inventory mismatch")
        replaced = {}
        for rel, pins in base_lock["files"].items():
            p = env / PurePosixPath(rel)
            require(rel in selected and p.is_file(), "portable file absent from specialist source")
            if rel in rec["merged"]:
                merged = rec["merged"][rel]
                require(sha(p) == selected[rel] == merged["specialist_sha256"] and
                        pins["before_sha256"] == merged["base_before_sha256"] and
                        sha(base / rel) == merged["base_linux_sha256"] == pins["after_sha256"],
                        "overlapping source changed: " + rel)
                replacement = overlay / rel
                replacement_sha = merged["merged_sha256"]
            else:
                require(sha(p) == selected[rel] == pins["before_sha256"], "unmerged specialist conflict: "+rel)
                replacement = base / rel
                replacement_sha = pins["after_sha256"]
            shutil.copy2(replacement, p)
            require(sha(p) == replacement_sha, "replacement changed")
            replaced[rel] = {"before":selected[rel], "after":replacement_sha}
        profile = read(base / "portable-profile.json")
        profile["profile_id"] += "-estate-" + case.lower()
        profile["specialty"] = {"case":case,"original_sources_sha256":rec["sources_sha256"],
            "merged_overlay_lock_sha256":sha(lock_file),"collector_allow_sha256":rec["linux_allow_sha256"],
            "collector_projection_sha256":rec["linux_projection_sha256"],"derived_replacements":replaced,
            "installation":"role-local Linux ELF/SO, original signed business evidence retained"}
        write(env / "portable-profile.json", profile)
        (env / "manifest.json").unlink()
        write(env / "manifest.json", inv(env))
        for name in ("project.py","ordinary-allow.json"):
            shutil.copy2(overlay / name, stage / name)
        return env

def _stop(proc):
    if proc.stdin and not proc.stdin.closed:
        proc.stdin.close()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGTERM)
        try: proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL);proc.wait(timeout=10)

def run(case, out, tools, pause=False, operation="accept"):
    out = Path(out).resolve()
    require(case in CASES and not out.is_relative_to(ROOT), "new external output directory required")
    if operation == "verify":
        return verify_existing(case, out, tools)
    require(operation in ("start","accept"),"unknown operation")
    require(not out.exists(), "choose fresh output")
    out.mkdir(parents=True)
    stage=out/"source"
    env=derive_estate(case,stage)
    proj=load(stage/"project.py","estate_projection")
    temp=out/"temp";temp.mkdir()
    record=[]
    with (out/"runtime.stderr").open("xb") as log:
        proc=subprocess.Popen(native_command(env,case,out/"native",tools),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=log,cwd=out,env=clean_environment(temp,tools),encoding="utf8",text=True,**process_options())
        outputs=queue.Queue()
        def collect():
            for line in proc.stdout: outputs.put(line.strip())
            outputs.put(None)
        threading.Thread(target=collect,daemon=True).start()
        try:
            for n,action in ((1,"next"),(2,"reset")):
                require(outputs.get(timeout=420)==f"READY {case} {n}", "runtime not ready; see runtime.stderr")
                view=out/f"front-{n}"
                scope=proj.projected(out/"native"/case,n,view)
                proj.validate(view,scope)
                print(f"READY {case} {n}   {view}",flush=True)
                if pause or operation=="start":
                    print(f"Enter {action} to continue.",flush=True)
                    require(input().strip()==action,"cancelled")
                proj.validate(view,scope)
                require(proc.poll() is None,"window closed early")
                record.append(sha(view/"scope.json"))
                proc.stdin.write(action+"\n");proc.stdin.flush()
            require(outputs.get(timeout=420)==f"VERIFIED {case}","missing completion")
        finally:
            _stop(proc)
    require(proc.returncode==0,"native runtime failed")
    verify_native(env,case,out/"native",tools)
    native=out/"native"/case
    cleanup=read(native/"shutdown.json")
    require(cleanup["temporary_removed"] and not any(cleanup["exit"].values()),"incomplete shutdown")
    write(out/"completed.json",dict(case=case,windows=record,source=sha(env/"manifest.json"),
        evidence=sha(native/"files.json"),profile=sha(env/"portable-profile.json")))
    print("VERIFIED",case,flush=True)
def rebind_retained_front(projection, source, native, n, scope):
    """Rebind retained declared inputs to independently verified native evidence; not a live collection."""
    area=native/f"round-{n}"
    chart=read(source/"ordinary-allow.json")[str(n)]
    require(set(scope)=={"stage","files","forms","targets"} and scope["stage"]==n,
            "retained window shape mismatch")
    require(set(scope["files"])==set(chart),"retained collection differs from exact allow list")
    for key,pin in chart.items():
        base=native if key.startswith("repos/") else area
        raw=projection.member(base,key).read_bytes()
        projection.body(key,raw,pin)
        require(scope["files"][key]==hashlib.sha256(raw).hexdigest(),
                "retained front/native file mismatch: "+key)
    expected_forms=(["inventory/cmdb-export.csv","inventory/names.csv","inventory/amendment.csv"] if n==1 else [])+[
            f"round-{n}/hsm-keys.csv",f"round-{n}/interviews.json"]
    require(scope["forms"]=={key:sha(projection.member(native,key)) for key in expected_forms},
            "retained front/native form mismatch")
    signed_scope=read(area/"scope.json")
    targets=[{k:row[k] for k in ("ip","node","dns","port")} for row in signed_scope["targets"]]
    require(signed_scope["phase"]==n and targets and scope["targets"]==targets,
            "retained front/native target mismatch")

def verify_existing(case,out,tools):
    record=read(out/"completed.json")
    require(record["case"]==case,"wrong case")
    with tempfile.TemporaryDirectory(prefix="estate-verify-",dir=out.parent) as temp:
        fresh=Path(temp)/"source"; expected=derive_estate(case,fresh)
        stage=out/"source"; env=stage/"environments"
        require(inv(env)==read(env/"manifest.json")==read(expected/"manifest.json") and
                sha(env/"manifest.json")==sha(expected/"manifest.json")==record["source"],
                "derived environment mismatch")
        require(sha(stage/"project.py")==sha(fresh/"project.py") and
                sha(stage/"ordinary-allow.json")==sha(fresh/"ordinary-allow.json"),
                "collector source mismatch")
        require(record["profile"]==sha(env/"portable-profile.json"),"profile mismatch")
        proj=load(fresh/"project.py","estate_verify_projection")
        native=out/"native"/case
        require(record["evidence"]==sha(native/"files.json"),"native evidence mismatch")
        verify_native(expected,case,out/"native",tools)
        for n in (1,2):
            view=out/f"front-{n}"
            require(record["windows"][n-1]==sha(view/"scope.json"),"window receipt changed")
            scope=read(view/"scope.json")
            proj.validate(view,scope)
            rebind_retained_front(proj, fresh, native, n, scope)
    print("VERIFIED",case,flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation",choices=("start","accept","verify"))
    p.add_argument("case",choices=CASES)
    p.add_argument("--out",type=Path,required=True)
    for name,default in (("go","go"),("cc","gcc"),("node","node"),("openssl","openssl")):p.add_argument("--"+name,default=default)
    a=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,"use python -I -B")
    run(a.case,a.out,resolve_tools(**{k:getattr(a,k) for k in ("go","cc","node","openssl")}),operation=a.operation)
if __name__=="__main__":main()
