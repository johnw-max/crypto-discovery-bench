"""File-level verification only. Neither invokes clients nor accesses the wrapping key."""
from pathlib import Path
import csv, json, hashlib
from f02_boundary import NODE,check_boundary
ROOT=Path(__file__).resolve().parent
LAYOUT={
    "custody":("token","wallet-custody",("wallet-custody.mjs","wallet-policy.json","wallet-link.mjs")),
    "issuer":("token","wallet-token-wrap",("wallet-issuer.mjs","wallet-channel.mjs")),
    "consumer":("decision","wallet-token-consumer",("wallet-consumer.mjs","wallet-channel.mjs")),
}
def check(ok,why):
    if not ok:raise ValueError("wallet "+why)
def get(p):return json.loads(p.read_bytes())
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def verify_wallet(out,n):
    body=out/"nodes"
    tech=get(out/"technical/f02-wallet-token.json")
    pick={role:body/host/area for role,(host,area,_) in LAYOUT.items()}
    custody=pick["custody"]
    issuer=pick["issuer"]
    auth=pick["consumer"]
    audit=get(custody/"custody-audit.json")
    actors=audit["actors"]
    check(audit["stage"]==tech["round"]==n and audit["session"]==tech["session"] and
          audit["cipher"]=="id-aes256-wrap-pad" and tech["algorithm"]=="AES-256-KWP","context")
    check(audit["actors"]==tech["actors"] and set(actors)==set(pick) and
          len(set(actors.values()))==3 and min(actors.values())>0,"roles")
    check(tech["custody_log"]==h(custody/"custody-audit.json") and get(auth/"token-receipt.json")==tech,"audit binding")
    isolation=get(custody/'isolation.json')
    check_boundary(isolation['container'],'custody',NODE)
    check(isolation['stage']==n and isolation['session']==audit['session'] and tech['isolation_sha']==h(custody/'isolation.json'),'isolation digest')
    linux=isolation['runtime']
    windows=isolation['link']
    check(linux==audit['runtime'] and linux['pid']==actors['custody']==1 and linux['platform']=='linux' and
          linux['euid']==linux['egid']==21004,'unverified custodian identity')
    check(windows['platform']=='linux' and windows['actors']=={r:actors[r] for r in ('issuer','consumer')} and
          windows['pid'] not in actors.values() and windows['kind']=='ready','native Linux link')
    check(isolation['code']==h(ROOT/'f02-assets/wallet-link.mjs')==h(custody/'wallet-link.mjs'),'application link changed')
    if n==2:
        earlier=get(out.parent/'round-1/nodes/token/wallet-custody/isolation.json')
        check({**earlier,'stage':2}==isolation,'custody carrier changed')
    vols=get(out/"volumes.json")
    allowed={
        "custody":{"custody-audit.json","held.json","isolation.json"},
        "issuer":{"retained.json","capture-export.csv","synthetic-token.json","token.kwp","client-audit.json"},
        "consumer":{"accepted.json","resolution.json","token.kwp","corrupt-control.kwp","client-audit.json",
                    "before-release.json","token-receipt.json"}|({"archive-replay-control.kwp"} if n==2 else set())}
    for role,(host,area,sources) in LAYOUT.items():
        directory=pick[role]
        installed=get(directory/"installed.json")
        runtime=linux if role=='custody' else windows
        if role=='custody':
            check(all(installed[k]==value for k,value in runtime.items()),'installed custody runtime')
        execution_files=[name for name in sources if name!='wallet-link.mjs']
        check(installed["pid"]==actors[role] and installed["role"]==role and installed["stage"]==n and
          installed["session"]==audit["session"] and installed["node"]==runtime["node"] and
          installed["openssl"]==runtime["openssl"],"runtime")
        check(installed["files"]=={k:h(ROOT/"f02-assets"/k) for k in execution_files}=={k:h(directory/k) for k in execution_files},"installed source")
        check(allowed[role]|set(sources)|{"installed.json"}=={x.name for x in directory.iterdir()},"unexpected file")
        check(area in vols["selected"][host] and vols["retained"][host][area]=={p.name:h(p) for p in directory.iterdir()},"selected files")
    policy=get(custody/"wallet-policy.json")
    check(policy["algorithm"]==tech["algorithm"] and policy["registry"]==tech["mechanism_registry"] and
          policy["operations"]=={"issuer":["wrap"],"consumer":["open","historical","alternate"]},"policy")
    incoming=get(issuer/"synthetic-token.json")
    capture=incoming["synthetic_capture"]
    decrypted=auth/"accepted.json"
    check(incoming["source_digest"]==tech["source_sha"]==h(issuer/"retained.json")==h(body/"bridge/partner-conversion/retained.json"),"source")
    check(incoming["round"]==n and incoming["scope"]=="wallet-settlement-proof" and capture["channel"]=="wallet" and
          capture["capture"]==tech["capture"] and get(issuer/"retained.json").count(capture)==1,"capture")
    check(h(issuer/"capture-export.csv")==h(body/"metro/terminal-capture/capture-export.csv"),"terminal")
    identity=[capture["merchant"],capture["channel"],capture["capture"],str(capture["cents"]),"captured"]
    check(hashlib.sha256("|".join(identity).encode()).hexdigest()==capture["source_digest"],"merchant binding")
    with (issuer/"capture-export.csv").open(encoding="utf8",newline="") as f:
        check(list(csv.reader(f)).count(identity+[capture["source_digest"]])==1,"capture source row")
    plain=h(issuer/"synthetic-token.json")
    blob=h(issuer/"token.kwp")
    check(plain==tech["accepted_sha"]==tech["input_sha"]==h(decrypted) and
          blob==h(auth/"token.kwp")==tech["envelope_sha"],"accepted bytes")
    check(audit["done"]==get(auth/"resolution.json")==dict(stage=n,issuer_source=tech["source_sha"],accepted=plain,
            received=blob,capture=capture["capture"]),"consumer response")
    check(tech["wrong_key"]==tech["corrupt"]=="rejected_integrity","negative status")
    mutated=bytearray((issuer/"token.kwp").read_bytes())
    mutated[-1]^=1
    check(bytes(mutated)==(auth/"corrupt-control.kwp").read_bytes(),"corrupt control drift")
    empty=hashlib.sha256(b"").hexdigest()
    expected={"issuer":[("wrap",plain,"wrapped",blob),("open",blob,"denied_role",empty),("export",empty,"denied_role",empty)],
              "consumer":[("wrap",blob,"denied_role",empty),("export",empty,"denied_role",empty),
                          ("open",h(auth/"corrupt-control.kwp"),"rejected_integrity",empty),("alternate",blob,"rejected_integrity",empty)]}
    states=[]
    if n==2:
        prior=out.parent/"round-1"
        first=get(prior/"technical/f02-wallet-token.json")
        check(first["session"]==tech["session"] and first["actors"]==actors,"restarted")
        old=h(auth/"archive-replay-control.kwp")
        check(old==first["envelope_sha"]==h(prior/"nodes/token/wallet-token-wrap/token.kwp") and
              tech["historical_control"]==dict(expected_previous=1,state="held_wrong_round",historical_recheck="accepted",envelope_sha=old),"prior")
        check(capture["source_digest"] not in {x["source_digest"] for x in get(prior/"nodes/token/wallet-token-wrap/retained.json")},"stale capture")
        expected["consumer"].extend([("open",old,"held_wrong_round",empty),("historical",old,"historical_only",first["input_sha"])])
        states.append(dict(status="historical_only",prior=first["input_sha"],accepted_exists=False))
    else:check(tech["historical_control"] is None,"unexpected previous round")
    states.append(dict(status="held_intake",request=blob,accepted_exists=False))
    check(states==get(auth/"before-release.json") and get(custody/"held.json")==dict(stage=n,request=blob,
      receipt=h(auth/"before-release.json"),accepted_exists=False),"acceptance before release")
    expected["consumer"].extend([("open",blob,"held_intake",empty),("open",blob,"accepted",plain)])
    operations=[]
    for role,entries in expected.items():
        observed=get(pick[role]/"client-audit.json")
        check(len(observed)==len(entries),"client operations")
        for serial,(entry,row) in enumerate(zip(entries,observed),1):
            action,before,status,after=entry
            check((row["action"],row["input"],row["status"],row["output"])==entry and
                  (row["bytes"]==0)==(after==empty) and row["serial"]==serial and row["pid"]==actors[role] and
                  row["stage"]==n and row["session"]==audit["session"],"client request")
            operations.append(dict(**row,role=role,custodian=actors["custody"]))
    check(operations==audit["operations"],"client versus custodian")
    return dict(session=audit["session"],actors=actors,operations=len(operations),receipt=h(out/"technical/f02-wallet-token.json"),
                observed=h(custody/"custody-audit.json"),source=tech["source_sha"],accepted=plain,envelope=blob)
