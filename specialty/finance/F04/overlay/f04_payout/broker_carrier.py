"""One tmpfs delivery volume for the two explicitly scoped F04 roles."""
import json
import subprocess
import uuid

from .payout import require
from .underwriting_carrier import CLI, ENDPOINT, client_env


MAIL = "/mail"
LABEL = "org.crypto-discovery-bench.f04.mailbox"
TMPFS = "uid=23283,gid=23283,mode=0755,size=2m,noexec,nodev,nosuid"


class Mailbox:
    def __init__(self, work):
        self.name = "f04-broker-mail-" + uuid.uuid4().hex
        self.work = work
        config = work / "mailbox-docker-config"
        config.mkdir()
        with (config / "config.json").open("x", encoding="utf-8") as stream:
            stream.write("{}\n")
        self.prefix = [str(CLI), "--config", str(config), "--host", ENDPOINT]
        self.attempted = False

    def command(self, *args, absent_ok=False):
        result = subprocess.run([*self.prefix, "volume", *args], cwd=self.work, env=client_env(),
                                capture_output=True, encoding="utf-8", timeout=20)
        if result.returncode and absent_ok and any(x in result.stderr.casefold() for x in ("no such volume", "not found")):
            return None
        require(result.returncode == 0, result.stderr.strip()[-1200:])
        return result.stdout

    def inspect(self, absent_ok=False):
        result = self.command("inspect", self.name, absent_ok=absent_ok)
        if result is None:
            return None
        row, = json.loads(result)
        require(row["Name"] == self.name and row["Labels"][LABEL] == self.name and row["Driver"] == "local",
                "mailbox ownership changed")
        require(row["Options"] == {"type": "tmpfs", "device": "tmpfs", "o": TMPFS}, "mailbox options changed")
        return row

    def start(self):
        self.attempted = True
        require(self.command("create", "--driver", "local", "--label", LABEL + "=" + self.name,
                             "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", "o=" + TMPFS, self.name).strip() == self.name,
                "mailbox creation did not give owned name")
        self.inspect()

    def close(self):
        if self.attempted and self.inspect(absent_ok=True) is not None:
            require(self.command("rm", self.name).strip() == self.name, "unexpected removed mailbox")
        require(not self.attempted or self.inspect(absent_ok=True) is None, "owned mailbox still exists")
        return {"volume": self.name, "ownedTmpfs": True, "confirmedAbsent": True}
