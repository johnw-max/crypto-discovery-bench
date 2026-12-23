"""Trusted local-engine admission. No pull, build, or remote endpoint."""
import argparse,hashlib,json,math,os,re,stat,subprocess
from pathlib import Path
from local_engine import discover_engine,verify_engine,command_prefix,command_env,spawn_flags,canonical_host_path,free_gib
IDS=re.compile(r"sha256:[0-9a-f]{64}")
ROLE_REFS={"node":"node@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530","python":"python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"}
ENV_FIELDS=("BENCH_RUNTIME_IMAGE","BENCH_NODE_IMAGE","BENCH_PYTHON_IMAGE","BENCH_RESERVE_GIB","BENCH_RUN_PARENT","BENCH_MANIFEST_SHA256")
def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def finance_env(values=None):
    out=command_env()
    values=os.environ if values is None else values
    out.update({k:values[k] for k in ENV_FIELDS if k in values})
    return out
def reserve(value):
    v=float(value);need(math.isfinite(v) and v>=2 and v<=512,"Reserve must be at least 2 GiB")
    return v
def image_ref(value,role):
    need(isinstance(value,str) and (IDS.fullmatch(value) or (role in ROLE_REFS and value==ROLE_REFS[role])),"Provide a full trusted local image ID or the declared role digest; no tags")
    return value
def validate_image(rows,ref,role):
    need(isinstance(rows,list) and len(rows)==1,"Image unavailable or ambiguous")
    row=rows[0];ident=row.get("Id","");cfg=row.get("Config") or {}
    need(IDS.fullmatch(ident) and row.get("Os")=="linux" and row.get("Architecture")=="amd64","Image must be exact Linux amd64")
    if IDS.fullmatch(ref):need(ident==ref,"Resolved image ID differs")
    else:need(ref in (row.get("RepoDigests") or []),"Pinned repository digest absent")
    need(not cfg.get("Volumes") and not cfg.get("Healthcheck"),"Image declares volumes or health checks")
    if role=="runtime":need(cfg.get("User")=="65532:65532","Build the declared portable runtime from source")
    if role in ("node","python"):need(not cfg.get("ExposedPorts"),"Role image exposes ports")
    if role=="python":need(not cfg.get("Entrypoint"),"Python role must lack a custom entrypoint")
    return ident
def local_image(prefix,ref,role):
    ref=image_ref(ref,role)
    p=subprocess.run([*prefix,"image","inspect",ref],capture_output=True,text=True,encoding="utf8",env=command_env(),timeout=30,**spawn_flags())
    need(p.returncode==0,"Trusted image not locally installed; provision it yourself before running")
    return validate_image(json.loads(p.stdout),ref,role)
def pinned_sources(repo,case):
    root=repo/"specialty/finance";q=root/case;manifest=repo/"manifest.json"
    catalog={row["path"]:row["sha256"] for row in json.loads(manifest.read_bytes())["files"]}
    lock=q/"source-lock.json"
    for p in (root/"local_engine.py",root/"admission.py",root/"runtime_preflight.py",lock):
        need(p.resolve()==p and p.is_file() and catalog.get(p.relative_to(repo).as_posix())==sha(p),"Public source pin differs: "+p.name)
    data=json.loads(lock.read_bytes());need(data.get("case")==case,"Case source lock mismatch")
    for rel,pin in data["files"].items():
        parts=Path(rel);need(not parts.is_absolute() and ".." not in parts.parts and parts.as_posix()==rel,"Unsafe case source")
        p=(root if rel in ("local_engine.py","runtime_preflight.py") else q)/parts
        need(p.resolve()==p and p.is_file() and sha(p)==pin and catalog.get(p.relative_to(repo).as_posix())==pin,"Case source differs: "+rel)
    return sha(lock),sha(manifest)
def run(case,out,runtime,node,python,reserve_gib):
    repo=Path(__file__).resolve().parents[2]
    root=repo/"specialty/finance";q=root/case
    need(case in ("F01","F02","F03","F04") and q.is_dir(),"Finance case profile unavailable")
    lock,manifest=pinned_sources(repo,case)
    need(case in ("F03","F04") or python,"A trusted Python role image is required")
    need(case not in ("F03","F04") or python is None,"F03/F04 need only a distinct Node role image")
    refs={"runtime":image_ref(runtime,"runtime"),"node":image_ref(node,"node")}
    if python:refs["python"]=image_ref(python,"python")
    reserve_gib=reserve(reserve_gib)
    need(free_gib()>=reserve_gib+0.9,"Insufficient free host memory; no engine writes")
    out=Path(os.path.abspath(out));need(not out.exists() and not out.is_symlink() and not out.is_relative_to(repo),"Use a new directory outside the checkout")
    parent=canonical_host_path(out.parent);need(parent.is_dir(),"Output parent must exist")
    out.mkdir();canonical_host_path(out)
    cfg=out/"admission-config";cfg.mkdir();(cfg/"config.json").write_text("{}")
    engine=discover_engine();prefix=command_prefix(engine,cfg)
    actual={role:local_image(prefix,ref,role) for role,ref in refs.items()}
    need(len(set(actual.values()))==len(actual),"Runtime and role images must be distinct")
    verify_engine(engine)
    values={"BENCH_RUNTIME_IMAGE":actual["runtime"],"BENCH_NODE_IMAGE":actual["node"],"BENCH_RESERVE_GIB":str(reserve_gib),"BENCH_RUN_PARENT":str(out),"BENCH_MANIFEST_SHA256":manifest}
    if python:values["BENCH_PYTHON_IMAGE"]=actual["python"]
    env=finance_env(values)
    supervisor=q/("supervise-f01.py" if case=="F01" else "supervise.py")
    cmd=[os.sys.executable,"-I","-B","-X","utf8",str(supervisor)]
    if case in ("F01","F03"):cmd+=["--repository",str(repo),"--run-parent",str(out),"--candidate-lock-sha256",lock]
    return subprocess.run(cmd,check=False,env=env,**spawn_flags()).returncode
