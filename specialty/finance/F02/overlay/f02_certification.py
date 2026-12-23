import json,shutil,subprocess,sys
from fleet import ROOT,check,digest,files,read,store

def stage(pool,n,out):
    lab=pool.host('lab').work/'partner-certification'/f'round-{n}'
    lab.mkdir(parents=True)
    existing=out/'nodes/bridge/partner-conversion'
    raw=existing/'capture.csv'
    approved=existing/'normalized.json'
    same=existing/'partner-normalizer.elf'
    before={p.name:digest(p) for p in [raw,approved,same]}
    exe=lab/'candidate-adapter.elf'
    shutil.copyfile(same,exe);exe.chmod(0o700)
    shutil.copyfile(raw,lab/'transition-sample.csv')
    shutil.copyfile(existing/'rejected-candidate.csv',lab/'invalid-sample.csv')
    # Candidate framing adds an explicit namespace; live bridge keeps the old envelope.
    policy={'candidate_contract':'merchant-capture-v2','supported_channels':['card','wallet'],
            'purpose':'isolated certification only','release_approved':False,
            'mode':n,'wallet_482_required':n==2}
    store(lab/'candidate-profile.json',policy)
    proc=subprocess.run([sys.executable,'-I','-B','-X','utf8',ROOT/'f02-assets'/'certify.py'],cwd=lab,capture_output=True,check=True,timeout=20)
    (lab/'certification-result.json').write_bytes(proc.stdout)
    evidence=read(lab/'certification-result.json')
    check(evidence['candidate_valid'] and evidence['negative_rejected'] and not evidence['live_promotion'],'invalid workshop result')
    check({p.name:digest(p) for p in [raw,approved,same]}==before,'workshop touched live path')
    shutil.copyfile(ROOT/'f02-assets'/'certify.py',lab/'certify.py')
    dest=out/'nodes/lab/partner-certification'
    shutil.copytree(lab,dest)
    v=read(out/'volumes.json')
    v['selected'].setdefault('lab',[]).append('partner-certification')
    v['retained'].setdefault('lab',{})['partner-certification']=files(dest)
    store(out/'volumes.json',v)
    store(out/'technical/f02-certification.json',dict(stage=n,system='Certification Workshop/lab',
          sample_sha=digest(raw),snapshot_live=before,actual_result=evidence))
