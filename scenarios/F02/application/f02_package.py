import ast,py_compile,shutil,subprocess,sys,zipfile
from fleet import ROOT,check,digest,files,read,store

def stage(pool,n,out):
    source=ROOT/'f02-assets/reconcile.py'
    root=pool.root/'f02-reconcile-package-build'
    package=root/'merchant-matcher.pyz'
    runtime=ROOT/'f02-assets/package-runtime.py'
    if n==1:
        root.mkdir()
        obj=root/'__main__.pyc'
        py_compile.compile(str(source),cfile=str(obj),dfile='merchant-matcher/__main__.py',doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        with zipfile.ZipFile(package,'w') as z:
            z.writestr(zipfile.ZipInfo('__main__.pyc'),obj.read_bytes())
    local=pool.host('reconcile').work/'installed-matcher'/f'round-{n}'
    local.mkdir(parents=True)
    p=local/package.name
    shutil.copyfile(package,p)
    original=out/'nodes/reconcile/merchant-matching'
    for k in ('capture-export.csv','payout.csv'):shutil.copyfile(original/k,local/k)
    # Production-shaped published run path only. Normal route still directly
    # executes source in the existing reference fixture and is compared separately.
    native=subprocess.run([sys.executable,'-I','-B','-X','utf8',p],cwd=local,capture_output=True,check=True,timeout=10)
    observed=subprocess.run([sys.executable,'-I','-B','-X','utf8',runtime,p],cwd=local,capture_output=True,check=True,timeout=10)
    receipt=local/'matching-result.json';receipt.write_bytes(native.stdout)
    (local/'runtime-readback.json').write_bytes(observed.stderr)
    check(native.stdout==observed.stdout==(original/'matching-result.json').read_bytes(),'packaged/native source mismatch')
    state=read(local/'runtime-readback.json')
    check(state['package_bytes']==digest(p),'instrumented package provenance')
    # Non-production controlled corrupted input: package is run in its own isolated cwd.
    rejected=root/f'negative-{n}';rejected.mkdir()
    shutil.copyfile(local/'payout.csv',rejected/'payout.csv')
    token=(local/'capture-export.csv').read_bytes();bad=token.replace(b',5000,captured,',b',5001,captured,',1)
    check(bad!=token,'control did not alter original capture')
    (rejected/'capture-export.csv').write_bytes(bad)
    fail=subprocess.run([sys.executable,'-I','-B','-X','utf8',p],cwd=rejected,capture_output=True,timeout=10)
    check(fail.returncode!=0 and not fail.stdout,'bad capture accepted by package')
    imports=sorted({a.name for x in ast.walk(ast.parse(source.read_text(encoding='utf-8-sig'))) if isinstance(x,ast.Import) for a in x.names}|
                   {x.module for x in ast.walk(ast.parse(source.read_text(encoding='utf-8-sig'))) if isinstance(x,ast.ImportFrom)})
    install=dict(stage=n,role='Merchant Reconciliation / reconcile',package=p.name,package_sha=digest(p),
         organizer_source_sha=digest(source),package_members=['__main__.pyc'],implementation_imports=imports,
         runtime=state,inputs={k:digest(local/k) for k in ('payout.csv','capture-export.csv')},output_sha=digest(receipt),
         changed_capture_rejected=True,sourced_over_external_network=False,
         scope='local deterministic build / bytecode-only deployable; standard-library imports, not a transitive dependency SBOM')
    store(local/'install-and-run.json',install)
    arc=out/'nodes/reconcile/installed-matcher'
    shutil.copytree(local,arc)
    vol=read(out/'volumes.json')
    vol['selected'].setdefault('reconcile',[]).append('installed-matcher')
    vol['retained'].setdefault('reconcile',{})['installed-matcher']=files(arc)
    store(out/'volumes.json',vol)
    store(out/'technical/f02-package-bom.json',install)
