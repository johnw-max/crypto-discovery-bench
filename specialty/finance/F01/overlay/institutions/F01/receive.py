'''Reporting desk intake for a settlement batch.'''


def receive(message, context):
    if message["batch"] != context["controlBatch"]:
        return {"dispatch": "unrelated-batch", "lastReceipt": None}
    matching = [notice for notice in message["notices"]
                if notice["number"] == context["responseNumber"]
                and notice["batch"] == context["controlBatch"] and notice["accepted"]]
    receipt = message["checkedReceipt"]
    if receipt is None:
        return {"dispatch": "waiting-for-receipt-check", "lastReceipt": None}
    return {"lastReceipt": receipt["label"],
            "dispatch": "ready" if len(matching) == 1 else "waiting-for-clearing-reply"}

# Private derivative only: the original reporting entry point now verifies the
# configured loan archive response as part of handling the signed settlement.
_original_receive = receive
def receive(message, context):
    import hashlib, http.client, ipaddress, json, socket, ssl
    from pathlib import Path
    result=_original_receive(message,context)
    stage=context.get("loan_report_stage")
    if stage is None:
        return result
    root=Path.cwd()
    cfg=json.loads((root/"loan-report-config"/"binding.json").read_bytes())
    assert cfg["selected"]=="active"
    result_archive,meta=_read_bound(cfg,root/'loan-report-ca.pem',stage)
    archive=result_archive
    data=meta['data'];leaf=meta['leaf'];source=meta['source']
    assert archive["batch"]==message["batch"] and archive["stage"]==stage
    result["loan_vault_report"]={"response_sha256":hashlib.sha256(data).hexdigest(),"source_ip":source,
        "leaf":leaf,"archive":archive}
    index_cfg=json.loads((root/"archive-index-binding.json").read_bytes())
    idx,info=_read_bound(index_cfg,root/"archive-index-ca.pem",stage)
    assert idx["stage"]==stage and idx["digest"]==archive["retained_record"] and idx["revision"]==1
    result["retained_index_lookup"]={"response_sha256":hashlib.sha256(info["data"]).hexdigest(),
        "source_ip":info["source"],"leaf":info["leaf"],"archive":idx}
    return result



def _read_bound(cfg,ca,stage):
    import hashlib,http.client,ipaddress,json,socket,ssl
    peer=cfg["active"]
    assert ipaddress.ip_address(cfg["source_ip"]).is_loopback and ipaddress.ip_address(peer["ip"]).is_loopback
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca))
    with socket.create_connection((peer["ip"],peer["port"]),5,source_address=(cfg["source_ip"],0)) as sock:
        with ctx.wrap_socket(sock,server_hostname=peer["dns"]) as tls:
            leaf=hashlib.sha256(tls.getpeercert(True)).hexdigest()
            assert leaf==peer["der"]
            source=tls.getsockname()[0]
            tls.sendall(f"GET /archive/{stage} HTTP/1.0\r\nHost: {peer['dns']}\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(tls) as reply:
                reply.begin()
                assert reply.status==200
                data=reply.read(16384)
    archive=json.loads(data)
    return archive,{"data":data,"leaf":leaf,"source":source}
