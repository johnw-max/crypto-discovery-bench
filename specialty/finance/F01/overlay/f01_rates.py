import base64,hashlib,json,shutil,subprocess,secrets,time
from pathlib import Path
from fleet import check,digest,files,read,request,store

def apply(pool,n,out,tool):
    source=Path(__file__).with_name("f01_rate_cache.mjs")
    host=pool.host("n451")
    live=host.work/"public-rate-cache"
    live.mkdir(exist_ok=True)
    shutil.copyfile(source,live/"cache.mjs")
    provision=pool.plant.folder
    ephemeral={}
    def run(*args):
        result=subprocess.run(args,cwd=live,capture_output=True,timeout=15)
        check(result.returncode==0,(args[0],result.stderr[-1200:]))
        return result.stdout
    if n==1:
        for p in ("rate-owner","corporate-owner"):
            run(tool,"genpkey","-algorithm","ED25519","-out",provision/(p+".key"))
    for p in ("rate-owner","corporate-owner"):ephemeral[p]=provision/(p+".key")
    run(tool,"pkey","-in",ephemeral["rate-owner"],"-pubout","-out","public-release-authority.pem")
    sheet=live/f"sheet-{n}.json"
    store(sheet,dict(edition=n,content="public-rate-sheet",transaction_enabled=False,published_rates={"term_12m_basis_points":240+10*n}))
    good=live/f"sheet-{n}.public.sig"
    wrong=live/f"sheet-{n}.corporate.sig"
    for key,sig in [("rate-owner",good),("corporate-owner",wrong)]:
        run(tool,"pkeyutl","-sign","-inkey",ephemeral[key],"-rawin","-in",sheet,"-out",sig)
    def manage(path,signature):
        return json.loads(run(pool.node,live/"cache.mjs",path,signature,str(n)))
    start=digest(live/"public-cache.json") if n==2 else None
    bad=manage(sheet,wrong)
    check(not bad["accepted"] and bad.get("cache_sha256")==start,"corporate signer mutated public cache")
    stale=manage(live/"sheet-1.json",live/"sheet-1.public.sig") if n==2 else None
    if stale:check(stale["reason"]=="stale-sheet" and stale.get("cache_sha256")==start,"stale release mutated cache")
    expected=manage(sheet,good)
    check(expected["accepted"] and expected["cache"]["edition"]==n and expected["cache"]["transactions_supported"] is False,"public page rebuild")
    before_loss=digest(live/"public-cache.json")
    (live/"public-cache.json").unlink()
    rebuilt=manage(sheet,good)
    check(rebuilt==expected and digest(live/"public-cache.json")==before_loss,"public cache rebuild mismatch")
    peer=getattr(pool,"public_rate_cache",None)
    if peer is None:
        peer=pool.public_rate_cache=pool.reserve(host.name,"rate-public-cache","rate-public-cache.test")
    crt=pool.plant.leaf("ratecache"+str(n),"site","rate-cache-"+str(n),"A",[peer.name],"EC",peer.name)
    peer.der=crt["meta"]["cert"]
    # The local rebuild is a reference. Only the installed cache's verified response may feed this display.
    publication=dict(stage=n,issued=time.monotonic_ns(),nonce=secrets.token_hex(16),sheet=digest(sheet),seal=digest(good),
                     authority=digest(live/"public-release-authority.pem"),program=digest(live/"cache.mjs"))
    print("RATE F01",n,base64.b64encode(json.dumps(publication).encode()).decode("ascii"),flush=True)
    delivered=json.loads(input())
    check(delivered["nonce"]==publication["nonce"] and delivered["stage"]==n,"wrong edition response")
    payload=base64.b64decode(delivered["body"],validate=True)
    check(payload==(live/"public-cache.json").read_bytes(),"published cache differs from native rebuild")
    store(out/"references/f01-rate-publication.json",dict(request=publication,receipt=delivered["witness"],
            trace=delivered["trace"],received_ns=time.monotonic_ns(),published_sha256=hashlib.sha256(payload).hexdigest()))
    peer.host.send("sites",alias=peer.role,mapping={peer.name:dict(chain=crt["chain"].read_text("ascii"),
         key=crt["key"].read_text("ascii"),stage=n,body=base64.b64encode(payload).decode("ascii"))})
    shutil.copyfile(crt["leaf"],live/"service.crt")
    body,rite=request(peer.peer,"/archive/"+str(n),crt["ca"],secrets.token_hex(16))
    _,off=request(peer.peer,"/transactions",crt["ca"],secrets.token_hex(16))
    net=peer.host.send("traffic",alias=peer.role)
    check([item["trace"] for item in net]==[rite["trace"],off["trace"]] and body==payload and rite["status"]==200 and off["status"]==404 and [r["status"] for r in net]==[200,404],"public page scope")
    scoped=out/"nodes"/host.name/"public-rate-cache"
    shutil.copytree(live,scoped)
    volumes=read(out/"volumes.json")
    volumes["selected"].setdefault(host.name,[]).append("public-rate-cache")
    volumes["retained"].setdefault(host.name,{})["public-rate-cache"]=files(scoped)
    store(out/"volumes.json",volumes)
    witness=out/"references"/"f01-rates-controls"
    witness.mkdir()
    run(tool,"pkey","-in",ephemeral["corporate-owner"],"-pubout","-out",witness/"corporate-authority.pem")
    store(out/"references"/"f01-public-rate-cache.json",dict(round=n,role=host.name,fixture_alias=peer.name,
          actual=expected,rebuilt_sha256=before_loss,corporate_signed_but_refused=bad,stale_signed_but_refused=stale,
          normal_tls=rite,nonpublic_path=off,service_receipts=net,original_endpoint_scope_not_overridden=True))
    return dict(**peer.peer,node=peer.host.name,alias=peer.role)

