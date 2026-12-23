"""Independent TLS handshake observation inside the isolated runner bridge."""
import sys,json, ssl, socket, hashlib, ipaddress
targets=json.load(sys.stdin)
assert isinstance(targets,list) and len(targets)<=512
out=[]
for t in targets:
    ip=str(ipaddress.ip_address(t["address"]));port=int(t["port"]);assert port!=2222 and 1<=port<=65535
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
    try:
        with socket.create_connection((ip,port),timeout=4) as raw:
            with ctx.wrap_socket(raw,server_hostname=t["sni"]) as s:
                out.append({"role":t["role"],"address":ip,"port":port,"sni":t["sni"],
                            "tlsVersion":s.version(),"cipher":s.cipher()[0],
                            "leafSHA256":hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()})
    except (OSError,ssl.SSLError) as e:
        out.append({"role":t["role"],"address":ip,"port":port,"sni":t["sni"],"error":str(e)[:160]})
print(json.dumps(out))
