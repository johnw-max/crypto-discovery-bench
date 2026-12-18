"""Install and operate the existing F04 underwriting authority role."""
import base64
import json
from pathlib import Path
import queue
import shutil
import threading

from .payout import digest, inventory, require, save
from .underwriting_carrier import UID, UnderwritingCarrier

FILES=("authority-policy.json","underwriting-authority.mjs")


class UnderwritingWorker:
    def __init__(self, repository, workspace, broker_pub, feed_pub, published_key):
        self.app=workspace/"app"
        self.app.mkdir(parents=True)
        self.work=workspace/"work"
        self.work.mkdir()
        for name in FILES:shutil.copyfile(repository/name,self.app/name)
        shutil.copyfile(broker_pub,self.app/"broker-public.pem")
        shutil.copyfile(feed_pub,self.app/"signing-feed.pem")
        self.installed=inventory(self.app)
        self.events=[]
        self.lines=queue.Queue()
        self.carrier=UnderwritingCarrier(self.app,self.work)
        self.child=None
        try:
            self.child=self.carrier.start()
            threading.Thread(target=self._read,daemon=True).start()
            ready=self._next()
            require(ready["type"]=="ready" and ready["role"]=="underwriting-decision","wrong approval worker")
            require(ready["pid"]>0 and ready["installation"]==self.installed,"underwriting install readback")
            require(ready["privateKeyExported"] is False,"underwriting key handling")
            self.namespace_pid=ready["pid"]
            self.inside={"uid":UID,"gid":UID,"interfaces":["lo"],"readOnlyRoot":True,
                "readOnlyInstall":True,"privateScratch":True}
            require(ready["boundary"]==self.inside,"underwriting role runtime boundary")
            self.runtime=self.carrier.boundary(True)
            published_key.write_bytes(ready["publicPem"].encode("ascii"))
            self.public_sha=digest(published_key)
        except BaseException as error:
            try:self.carrier.cleanup()
            except Exception as cleanup:error.add_note("underwriting cleanup: "+str(cleanup))
            if self.child is not None and self.child.poll() is None:
                self.child.kill()
                self.child.wait(timeout=5)
            raise

    def _read(self):
        try:
            for line in self.child.stdout:self.lines.put(json.loads(line))
        except Exception as exc:self.lines.put(exc)
        finally:self.lines.put(None)

    def _next(self):
        event=self.lines.get(timeout=15)
        if isinstance(event,Exception):raise event
        require(event is not None,"underwriting worker exited")
        return event

    def _request(self, value):
        self.child.stdin.write(json.dumps(value)+"\n")
        self.child.stdin.flush()
        return self._next()

    def review(self,stage,feed,*,mode="review",packet=None,offer=None,target=None):
        def encode(path):return base64.b64encode(path.read_bytes()).decode("ascii")
        request={"type":mode,"stage":stage,"feed":encode(feed)}
        if packet is not None:
            request.update(packet=encode(packet),offer=encode(offer))
        response=self._request(request)
        require(response["stage"]==stage and response.get("feedDigest")==digest(feed),"wrong underwriting lineage")
        if target is not None:
            require(response["type"]=="signed","operator did not approve grounded request")
            envelope=base64.b64decode(response.pop("signed"),validate=True)
            with target.open("xb") as f:f.write(envelope)
            require(digest(target)==response["signedDigest"] and digest(packet)==response["packetDigest"] and
                    digest(offer)==response["offerDigest"],"underwriting transfer changed")
        else:
            require(response["type"]=="held" and response["reason"]=="missing_broker_packet" and
                    "signed" not in response,"unexpected underwriting at first round")
        self.events.append(response|{"action":mode})
        return response

    def snapshot(self,n,out):
        require(inventory(self.app)==self.installed and not any(self.work.iterdir()),"underwriting install/work drift")
        require(self.carrier.boundary(True)==self.runtime,"underwriting container changed before seal")
        target=out/"nodes/n281/underwriting-authority"
        shutil.copytree(self.app,target)
        save(out/"technical/f04-underwriting-authority.json",{"stage":n,"system":"n281",
            "role":"underwriting-decision","namespacePid":self.namespace_pid,
            "runtime":self.runtime,"inside":self.inside,"privateKeyExported":False,
            "application":"n281:/apps/underwriting-authority","installed":inventory(target),
            "publicKeySha256":self.public_sha,"actions":[x for x in self.events if x["stage"]==n],
            "boundary":"native isolated no-network nonroot underwriting role; the receiving policy role is independently recorded"})

    def close(self):
        try:
            require(self.child.poll() is None,"underwriting worker exited unexpectedly")
            response=self._request({"type":"quit"})
            require(response["type"]=="quit","underwriting worker did not acknowledge close")
            self.child.stdin.close()
            require(self.child.wait(timeout=10)==0,"underwriting worker exited unsuccessfully")
        except BaseException as error:
            try:self.carrier.cleanup()
            except Exception as cleanup:error.add_note("underwriting cleanup: "+str(cleanup))
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait(timeout=5)
            raise
        removed=self.carrier.cleanup()
        return {"namespacePid":self.namespace_pid,"role":"underwriting-decision","exit":self.child.returncode,
                "actorQuit":True,**removed}
