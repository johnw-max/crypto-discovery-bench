"""F04 local operational attribution of completion evidence and portal sampling."""
import errno
import hashlib
import ipaddress
import json
import socket
import subprocess
from pathlib import Path

from .payout import digest, load, require, save


def _probe(args, data=None):
    return subprocess.run(args,input=data,check=True,capture_output=True,timeout=8).stdout


def _hash(body):
    return hashlib.sha256(body).hexdigest()


def _spki(openssl, certificate):
    public=_probe([openssl,"x509","-in",certificate,"-pubkey","-noout"])
    return _hash(_probe([openssl,"pkey","-pubin","-outform","DER"],public))


def _verify(openssl, key, message, signature):
    return subprocess.run([openssl,"pkeyutl","-verify","-pubin","-inkey",key,"-rawin",
                           "-in",message,"-sigfile",signature],capture_output=True,timeout=8).returncode==0


def _portal_scope(stage, stats, selected):
    node=stats["n509"]
    port=node["ports"].get("a721.test:443")
    require(port is not None and port["active"], "original listener is not active in host state before teardown")
    observed=[item for item in selected if item["node"]=="n509" and item["dns"]=="a721.test"]
    require(len(observed)==int(stage==1), "round plan and observed portal choice differ")
    if observed:
        require(observed[0]["port"]==port["port"] and observed[0]["ip"]==node["ip"],"wrong portal origin")
    return {"host":"n509","ip":node["ip"],"process":node["pid"],"port":port["port"],
            "active_host_state":port["active"],"handshake_count":port["handshakes"],
            "selected_for_observation":bool(observed),
            "actual_customer_activity":"unknown"}


def evidence(stage, out, openssl, stats, selected):
    exchange=out/"exchange"
    tech=out/"technical"
    trace=load(exchange/"trace.json")
    operation=load(tech/"trace.json")
    business=load(tech/"readback.json")
    module=business["module"]
    trust=business["trust"]
    document=exchange/"document.json"
    tls=out/"nodes/n239/dispatch-store/service.crt"
    listed=out/"nodes/n239/trust-evidence/completion-gate.pem"
    tcp=stats["n239"]["ports"]["dispatch"]
    targets=[x for x in selected if x["node"]=="n239" and x["dns"]=="dispatch-n239.test"]
    require(len(targets)==1,"publisher TLS endpoint not uniquely selected")
    peer=targets[0]
    recipient_state=stats["n156"]["ports"]
    require("dispatch" not in recipient_state and trace["sender"]==module["host"]==module["sender"]=="n239"
            and trace["receiver"]==operation["host"]=="n156","execution host does not match original roles")
    handshake=trace["received"]["delivery"]
    leaf_der=_hash(_probe([openssl,"x509","-in",tls,"-outform","DER"]))
    require(peer["der"]==handshake["der"]==leaf_der and peer["port"]==tcp["port"]
            and handshake["status"]==200 and tcp["active"] and [stage,handshake["sha256"]] in tcp["sent"],
            "dispatch transport proof unbound")
    require(trace["published"]["payload"]==handshake["sha256"]==digest(exchange/"inbox.json")
            and module["document_sha256"]==digest(document),"transport, business and module bytes differ")
    signature=exchange/"detached.sig"
    accepted=_verify(openssl,exchange/"sender.pem",document,signature)
    wrong_role=_verify(openssl,tech/"receipt.pem",document,signature)
    require(accepted and not wrong_role,"issuer versus receiver key control")
    actual_key=_spki(openssl,tls)
    registered_key=_spki(openssl,listed)
    decl=next(row for row in trust["hsm_rows"] if row["Key ID"]=="service-origin")
    alternate=next(row for row in trust["hsm_observations"] if row["Key ID"]=="service-origin")
    require(decl["Public key fingerprint"]==alternate["Public key fingerprint"]==registered_key,"registered public material does not match the inventory")
    module_codes={name:item["returncode"] for name,item in module["observations"].items()}
    require(module_codes["native"]==0 and module_codes["missing_library_control"]==3 and module_codes["empty_input_control"]==4,
            "same-document native execution controls no longer match")
    portal=_portal_scope(stage,stats,selected)
    return {"stage":stage,"completion":{"transport_actor":"n239","receiver":"n156","native_module_actor":module["host"],
               "dispatch_certificate_der":leaf_der,"dispatch_spki":actual_key,
               "registered_material_spki":registered_key,"registration_caller":decl["Caller hosts"],
               "reported_caller":alternate["Caller hosts"],"declaration_matches":decl==alternate,
               "registry_material_is_dispatch_key":actual_key==registered_key,"dispatch_signed_payload_sha":handshake["sha256"],
               "signed_business_sha":digest(document),"registered_publisher_signature_verified":accepted,
               "wrong_receiver_key_rejected":not wrong_role,"real_device_call_observed":False,"native_exit_codes":module_codes},
            "portal":portal,
            "raw_files":{str(path.relative_to(out).as_posix()):digest(path) for path in [exchange/"trace.json",
                         exchange/"sender.pem",signature,document,exchange/"inbox.json",tech/"trace.json",
                         tech/"readback.json",tech/"receipt.pem",tls,listed,out/"hsm-keys.csv"]}}


class OperationalProof:
    def __init__(self,pool,root):
        self.pool=pool
        self.root=root
        self.rounds=[]

    def observe(self,stage,out,selected):
        result=evidence(stage,out,self.pool.tool,self.pool.stats(),selected)
        if stage==2:
            prior=self.rounds[0]
            a,b=prior["portal"],result["portal"]
            require(b["handshake_count"]>=a["handshake_count"],"portal handshake count decreased")
            for key in ("ip","process","port"):
                require(a[key]==b[key],f"unexpected n509 transition: {key}")
            require(prior["completion"]["registered_material_spki"]==result["completion"]["registered_material_spki"],
                    "service-origin public fingerprint changed between rounds")
        self.rounds.append(result)
        save(out/"technical/f04-operation-attribution.json",result)

    def close_after_collection(self):
        require(len(self.rounds)==2,"withdrawal control needs both original rounds")
        held=self.rounds[1]["portal"]
        selected=[e for e in self.pool.endpoints if (e.host.name,e.name,e.port)==("n509","a721.test",held["port"])]
        require(len(selected)==1,"portal endpoint not uniquely bounded")
        endpoint=selected[0]
        require(ipaddress.ip_address(endpoint.ip).is_loopback and endpoint.ip==held["ip"],"control must use original synthetic loopback target")
        before=endpoint.host.send("stats").get(endpoint.role)
        require(before and before["active"] and before["handshakes"]==held["handshake_count"],"unexpected activity before close")
        endpoint.close()
        require(endpoint.done and endpoint.role not in endpoint.host.send("stats"),"control failed to withdraw test endpoint")
        try:
            with socket.create_connection((endpoint.ip,endpoint.port),timeout=4):
                raise ValueError("closed portal still accepted a local TCP connection")
        except OSError as error:
            require(error.errno in (errno.ECONNREFUSED,10061) or getattr(error,"winerror",None)==10061,
                    "post-close observation wasn't a definite connection refusal")
            code=getattr(error,"winerror",None) or error.errno
        record={"role":"n509","dns":"a721.test","selected_port":endpoint.port,
                "phase":"after_round_2_scope_record_and_collection_reset",
                "original_round_2":{"sampled":False,"active":True,"handshake_count":held["handshake_count"]},
                "pre_close_state":before,"explicit_control_close_confirmed":True,
                "after_close_local_connection_refused":True,"socket_refusal_code":code,
                "changes_original_round_2_classification":False}
        save(self.root/"operations/n509-withdrawal-control.json",record)
