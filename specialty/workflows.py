"""Run the six business workflows against a freshly derived Linux amd64 base."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import derive_base, resolve_tools, clean_environment, process_options, verify_native, require

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scenarios'))
from run_workflows import CASES, check_sources, output_path, sha256, read_receipt

def run_case(case,out,tools,operation='accept',workspace=None,build_cache=None):
    """Dispatch accept/start or independently verify a completed Linux workflow."""
    require(operation in {'accept','start','verify'},'Unsupported workflow operation')
    if operation=='verify':
        out=Path(out).expanduser().resolve(strict=True)
        require(out.is_dir() and not out.is_relative_to(ROOT),'Use a completed external output directory')
    else:
        out=output_path(out)
    folder = check_sources(case)
    tools=resolve_tools(**tools)
    binding = {'python':str(Path(sys.executable).resolve(strict=True)), **tools}
    sealed = {k:[v,sha256(Path(v))] for k,v in binding.items()}
    with tempfile.TemporaryDirectory(prefix='specialty-workflow-',dir=Path(workspace).resolve(strict=True) if workspace else out.parent) as temp:
        scratch=Path(temp)
        stage=derive_base(ROOT,scratch/'environment')
        if operation=='verify':
            read_receipt(case,folder,out)
            receipt=json.loads((out/'receipt.json').read_bytes())
            require(receipt['runtimeProfile']=='linux-amd64','Wrong runtime profile')
            verify_native(stage,case,out/'native',tools)
            print(f'{case} independently verified existing Linux business windows: {out}')
            return
        file=scratch/'tools.json'
        file.write_text(json.dumps(sealed),encoding='utf8')
        env=clean_environment(scratch, tools)
        env['QZ_WORKFLOW_LINUX_STAGE']=str(stage)
        if build_cache:
            cache=Path(build_cache).resolve(strict=True)
            require(cache.is_dir() and cache.name=='build', 'Expected a trusted local Go build cache directory named build')
            env['QZ_WORKFLOW_CACHE_DIR']=str(cache)
            env['QZ_WORKFLOW_CACHE_ENTRY']=str(ROOT/'specialty/workflow-native-cache.py')
        argv=[tools['node'],'--no-warnings',str(folder/'run.mjs'),'field',str(ROOT/'environments'),str(out)]
        if case=='M01':
            for name,path in binding.items(): argv += ['--'+name,path]
        else: argv += [str(file)]
        if operation=='start': argv.append('--pause')
        subprocess.run(argv, cwd=folder, env=env, check=True, **process_options())
        read_receipt(case,folder,out)
        verify_native(stage,case,out/'native', tools)
        receipt=json.loads((out/'receipt.json').read_bytes())
        require(receipt['runtimeProfile']=='linux-amd64','Wrong runtime profile')
    print(f'{case} verified both Linux business windows. Receipt: {out/"receipt.json"}')

def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('case', choices=CASES)
    p.add_argument('--out', required=True)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--pause', action='store_true')
    mode.add_argument('--verify', action='store_true')
    p.add_argument('--build-cache', type=Path, help='Optional trusted local Go build cache; never reuses scenario evidence.')
    for key, default in [('node','node'),('go','go'),('cc','gcc'),('openssl','openssl')]:
        p.add_argument('--'+key, default=default)
    args = p.parse_args()
    try:
        run_case(args.case,args.out,{key:getattr(args,key) for key in ('node','go','cc','openssl')},'verify' if args.verify else 'start' if args.pause else 'accept',build_cache=args.build_cache)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        p.exit(1,f'Cannot complete Linux workflow: {exc}\n')

if __name__=='__main__':
    main()
