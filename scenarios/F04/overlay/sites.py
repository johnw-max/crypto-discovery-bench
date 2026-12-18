"""Fixed, named local readbacks from a single socket; only the controller supplies peers."""
import http.client,ssl,tempfile,threading,socket,hashlib,base64
from pathlib import Path
from origin_revalidation import local_peer, path_for

def require(ok):
    if not ok:
        raise ValueError('unexpected site state')

def context(work, chain, key):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(['http/1.1'])
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        pem=Path(scratch)/'leaf.pem'
        signer=Path(scratch)/'signer.pem'
        pem.write_text(chain,encoding='ascii')
        signer.write_text(key,encoding='ascii')
        ctx.load_cert_chain(pem,signer)
    return ctx

def apply(server,config,work):
    # Replace the context as a unit. Keep the listener bound across rotations.
    table={}
    for dns,cfg in config.items():
        require(dns.endswith('.test') and dns not in table)
        ctx=context(work,cfg['chain'],cfg['key'])
        if cfg.get('origin'):
            require(cfg['origin']['dns'].endswith('.test'))
            pem=work/(dns+'.trust')
            pem.write_text(cfg['trust'],encoding='ascii')
        revalidation=cfg.get('revalidation')
        if revalidation:
            require(cfg['stage']==2 and 'body' in cfg and not cfg.get('origin'))
            path_for(revalidation['token'])
            if 'source' in revalidation:
                peer=revalidation['source']
                require(dns=='claims-review.indemnity.test' and peer['dns']=='indemnity-records.indemnity.test'
                        and local_peer(peer))
                (work/(dns+'.revalidation.trust')).write_text(revalidation['trust'],encoding='ascii')
            else:
                require(dns=='indemnity-records.indemnity.test')
            revalidation['consumed']=False
        table[dns]=(ctx,cfg)
    def select(sock,name,context):
        if name not in table:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        sock.context=table[name][0]
        sock.channel=name
        sock.policy=table[name][1]
    listener=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    listener.minimum_version=ssl.TLSVersion.TLSv1_2
    if len(config)==1:
        curve=next(iter(config.values())).get('curve')
        if curve:listener.set_ecdh_curve(curve)
    listener.sni_callback=select
    server.ctx=listener
    server.changes+=1
    server.journal=[]
    if server.thread is None:
        server.server_activate()
        server.thread=threading.Thread(target=server.serve_forever,args=(0.04,),daemon=True)
        server.thread.start()

def serve(handler,work,request):
    name=handler.connection.channel
    cfg=handler.connection.policy
    code=200
    report=None
    body=b''
    action=None
    revalidation=cfg.get('revalidation')
    if handler.headers.get('Host')!=name:
        code=421
    elif revalidation and handler.path==path_for(revalidation['token']):
        action=handler.path
        if revalidation['consumed']:
            code=409
        else:
            revalidation['consumed']=True
            if 'source' in revalidation:
                body,report=request(revalidation['source'],action,work/(name+'.revalidation.trust'))
                code=report['status']
            else:
                body=base64.b64decode(cfg['body'],validate=True)
    elif handler.path!='/archive/'+str(cfg['stage']):
        code=404
    elif cfg.get('origin'):
        body,report=request(cfg['origin'],handler.path,work/(name+'.trust'))
        code=report['status']
    else:
        body=base64.b64decode(cfg['body'],validate=True)
    entry=dict(name=name,status=code,sha256=hashlib.sha256(body).hexdigest(),origin=report)
    if action is not None:entry['revalidation']=action
    handler.server.journal.append(entry)
    handler.send_response(code)
    handler.send_header('Content-Type','application/octet-stream')
    handler.send_header('Content-Length',str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)

def contrast(peer,sibling,trust,n,request):
    # All three clients use this exact local socket. No alternate destination.
    ip,port,dns=peer['ip'],peer['port'],peer['dns']
    import ipaddress
    require(ipaddress.ip_address(ip).is_loopback)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(trust))
    with socket.create_connection((ip,port),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname=dns) as conn:
            require(hashlib.sha256(conn.getpeercert(True)).hexdigest()==peer['der'])
            conn.sendall(('GET /archive/'+str(n)+' HTTP/1.0\r\nHost: '+sibling+'\r\n\r\n').encode('ascii'))
            reply=http.client.HTTPResponse(conn)
            reply.begin()
            require(reply.status==421 and not reply.read())
    # Use no SNI with trust enabled. The server itself must reject it.
    ctx.check_hostname=False
    denied=[]
    for requested in [None,'unassigned.test']:
        try:
            with socket.create_connection((ip,port),timeout=5) as raw:
                with ctx.wrap_socket(raw,server_hostname=requested):
                    raise ValueError('unexpected fallback route')
        except ssl.SSLError as err:
            require('UNRECOGNIZED_NAME' in str(err.reason))
            denied.append(err.reason)
    stale=request(peer,'/archive/'+str(3-n),trust)[1]
    require(stale['status']==404)
    return dict(crossed=reply.status,other_round=stale['status'],absent=denied[0],unknown=denied[1])
