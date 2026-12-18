import hashlib,json,subprocess
from pathlib import Path
root=Path.cwd()
policy=json.loads((root/'candidate-profile.json').read_bytes())
def exec_vendor(name):
    return subprocess.run([root/'candidate-adapter.exe',root/name],capture_output=True,timeout=12)
good=exec_vendor('transition-sample.csv');bad=exec_vendor('invalid-sample.csv')
assert good.returncode==0 and bad.returncode!=0 and not bad.stdout
rows=json.loads(good.stdout)
assert rows and all(x['channel'] in policy['supported_channels'] and x['cents']>0 for x in rows)
found=any(x['capture']=='482' and x['channel']=='wallet' for x in rows)
assert found==policy['wallet_482_required']
envelope={'profile':policy['candidate_contract'],'records':rows}
data=(json.dumps(envelope,sort_keys=True,separators=(',',':'))+'\n').encode()
(root/'candidate-output.json').write_bytes(data)
assert not policy['release_approved']
print(json.dumps(dict(candidate_valid=True,negative_rejected=True,live_promotion=False,actual_candidate_bytes=hashlib.sha256(data).hexdigest(),
                      rows=len(rows),wallet_482_certified=found,failure=bad.stderr.decode().strip())))
