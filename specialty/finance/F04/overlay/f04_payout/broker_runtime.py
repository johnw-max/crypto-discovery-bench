"""Install n839 and let the actual policy receiver pull its signed deliveries."""
import base64
import json
import shutil

from .broker_carrier import Mailbox
from .payout import digest, inventory, require, save
from .policy_issue_worker import PolicyIssueWorker, exclusive
from .underwriting_carrier import BROKER, NoNetworkRoleCarrier


class BrokerOrigin(PolicyIssueWorker):
    def __init__(self, repository, workspace, public, mailbox):
        self.app = workspace / "app"
        self.app.mkdir(parents=True)
        self.work = workspace / "work"
        self.work.mkdir()
        for name in ("broker-intake.mjs", "broker-worker.mjs"):
            shutil.copyfile(repository / name, self.app / name)
        self.installed = inventory(self.app)
        self.events = []
        self.start_actor(NoNetworkRoleCarrier(self.app, self.work, BROKER, mailbox.name))
        try:
            ready = self._next()
            require(ready["type"] == "ready" and ready["role"] == "broker-origin" and ready["uid"] == BROKER.uid and
                    ready["privateKeyExported"] is False and ready["mailboxEntries"] == [] and
                    ready["installed"] == self.installed, "broker ready scope")
            self.info = self.carrier.boundary(True)
            self.namespace_pid = ready["pid"]
            require(type(self.namespace_pid) is int and self.namespace_pid > 0, "broker namespace process")
            with public.open("x", encoding="ascii", newline="") as stream:
                stream.write(ready["publicPem"])
            self.public_sha = digest(public)
        except BaseException as error:
            self.failed_start(error)
            raise

    def publish(self, label, incoming):
        result = self.send({"type": "publish", "stage": 2, "label": label,
                            "offer": base64.b64encode(incoming.read_bytes()).decode("ascii")})
        require(result["type"] == "published" and result["stage"] == 2 and result["label"] == label and
                result["offerSha256"] == digest(incoming) and result["pid"] > 0, "broker publication")
        self.events.append(result)
        return result

    def snapshot(self, out):
        require(self.carrier.boundary(True) == self.info and inventory(self.app) == self.installed,
                "broker running installation changed")
        target = out / "nodes/n839/broker-origin"
        shutil.copytree(self.app, target)
        save(out / "technical/f04-broker-origin.json", {
            "stage": 2, "system": "n839", "role": "broker-origin", "runtime": self.info,
            "namespacePid": self.namespace_pid, "publicKeySha256": self.public_sha,
            "installed": inventory(target), "privateKeyExported": False, "publications": self.events,
        })

    def close(self):
        return self.stop_actor("broker-origin", lambda row: row == {
            "type": "quit", "count": 3, "privateScratchEmpty": True,
        })


class Delivery:
    def __init__(self, runtime, repository, public):
        self.mailbox = Mailbox(runtime)
        self.sender = None
        try:
            self.mailbox.start()
            self.sender = BrokerOrigin(repository, runtime / "broker-runtime", public, self.mailbox)
        except BaseException as error:
            try:
                self.mailbox.close()
            except Exception as cleanup:
                error.add_note("broker mailbox cleanup: " + str(cleanup))
            raise

    def pull(self, actor, label, origin, prepared, raw, packet):
        sent = self.sender.publish(label, origin)
        response = actor.pull_mail(2, label)
        duplicate = actor.pull_mail(2, label) if label == "warehouse-v2" else None
        require(response["status"] == "received" and all(response[key] == sent[key] for key in
                ("offerSha256", "packetSha256")), "broker-to-policy bytes changed")
        if duplicate is not None:
            require(duplicate == {"type": "pulled", "stage": 2, "label": label, "status": "duplicate",
                                  "offerSha256": sent["offerSha256"], "packetSha256": sent["packetSha256"]},
                    "duplicate pull changed authorization or bytes")
        exclusive(raw, response["offer"])
        exclusive(packet, response["packet"])
        shutil.copyfile(packet, prepared)
        require(digest(origin) == digest(raw) == sent["offerSha256"] and
                digest(packet) == digest(prepared) == sent["packetSha256"], "retained delivery bytes changed")
