import csv,io,shutil,subprocess
from fleet import ROOT,check,digest,files,read,store
def stage(pool,n,out):
    assets=ROOT/'f02-assets'
    home=pool.host('bridge').work/'partner-conversion'
    folder=home/f'round-{n}'
    folder.mkdir(parents=True)
    exe=folder/'partner-normalizer.elf'
    shutil.copyfile(assets/exe.name,exe);exe.chmod(0o700)
    live=out/'nodes/metro/terminal-capture/capture-export.csv'
    raw=folder/'capture.csv'
    shutil.copyfile(live,raw)
    good=folder/'normalized.json'
    p=subprocess.run([exe,raw],cwd=folder,capture_output=True,check=True,timeout=12)
    good.write_bytes(p.stdout)
    rows=read(good)
    check(any(x['channel']=='wallet' and x['capture']=='482' for x in rows)==(n==2),'partner late capture')
    stable=home/'last-accepted.json'
    shutil.copyfile(good,stable)
    before=digest(stable)
    corrupted=folder/'rejected-candidate.csv'
    fields=list(csv.reader(io.StringIO(raw.read_text(encoding='utf-8'))))
    fields[-1][3]=str(int(fields[-1][3])+1)
    with corrupted.open('w',encoding='utf-8',newline='') as stream:
        csv.writer(stream,lineterminator='\n').writerows(fields)
    failed=subprocess.run([exe,corrupted],cwd=folder,capture_output=True,timeout=12)
    check(failed.returncode!=0 and not failed.stdout and b'source checksum mismatch' in failed.stderr,'invalid capture accepted')
    # Commit only successful conversions; archive a physical readback of retained output.
    shutil.copyfile(stable,folder/'retained.json')
    check(digest(stable)==before==digest(folder/'retained.json'),'rejected candidate displaced last valid conversion')
    stage=out/'nodes/bridge/partner-conversion'
    shutil.copytree(folder,stage)
    vol=read(out/'volumes.json')
    vol['selected'].setdefault('bridge',[]).append('partner-conversion')
    vol['retained'].setdefault('bridge',{})['partner-conversion']=files(stage)
    store(out/'volumes.json',vol)
    store(out/'technical/f02-partner-conversion.json',dict(round=n,role='Partner Format Bridge / bridge',vendor_installer=digest(exe),metro_capture=digest(live),
          normalized=before,retained=digest(folder/'retained.json'),error=failed.stderr.decode().strip(),emitted_failed_bytes=len(failed.stdout),
          count=len(rows),late_wallet_482=n==2))
