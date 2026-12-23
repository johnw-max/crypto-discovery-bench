"""Synchronous adapter for F04 native role containers on the local engine."""
from pathlib import Path
import json
import queue
import subprocess
import threading


class StageReceipt:
    def __init__(self, node, root, scratch, mode="native-container-direct-tls"):
        self.root = Path(root)
        self.program = Path(__file__).resolve().parent / "container-stage-receipt.mjs"
        self.jobs = queue.Queue()
        self.finished = False
        self.child = subprocess.Popen(
            [node, self.program, self.root, scratch, mode], cwd=self.program.parent,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8",
        )
        threading.Thread(target=self._collect, daemon=True).start()
        try:
            ready = self._take(timeout=240)
            if ready.get("type") != "ready" or ready.get("mode") != mode:
                raise ValueError(ready)
        except BaseException as error:
            try:
                self.close()
            except Exception as cleanup:
                error.add_note(str(cleanup))
            failure = self.root / "payout-container-failure.json"
            if failure.is_file():
                error.add_note(json.loads(failure.read_bytes())["primary"]["message"])
            raise

    def _collect(self):
        try:
            for line in self.child.stdout:
                self.jobs.put(json.loads(line))
        except BaseException as error:
            self.jobs.put(error)
        finally:
            self.jobs.put(None)

    def _take(self, timeout=180):
        event = self.jobs.get(timeout=timeout)
        if event is None:
            raise RuntimeError("stage receipt worker exited")
        if isinstance(event, BaseException):
            raise event
        return event

    def ask(self, action, number=None):
        payload={"type":action}
        if number is not None:payload["stage"]=number
        self.child.stdin.write(json.dumps(payload)+"\n")
        self.child.stdin.flush()
        return self._take()

    def before_seal(self, number, phase):
        if Path(phase) != self.root / f"round-{number}":
            raise ValueError("runtime phase path did not match the requested round")
        response=self.ask("before",number)
        if response.get("type")!="staged":
            raise ValueError(response)
        return response

    def after_seal(self, number):
        response=self.ask("after",number)
        if response.get("type")!="sealed":
            raise ValueError(response)
        if number==2:self.finished=True
        return response

    def close(self):
        if self.child.poll() is None:
            try:
                if self.ask("quit").get("type") != "quit":
                    raise RuntimeError("container shutdown was not acknowledged")
                self.child.stdin.close()
                if self.child.wait(timeout=15) != 0:
                    raise RuntimeError("container broker failed during shutdown")
            except Exception:
                self.child.kill()
                self.child.wait(timeout=5)
                raise

        elif self.child.returncode != 0:
            failure = self.root / "payout-container-failure.json"
            detail = json.loads(failure.read_bytes())["primary"]["message"] if failure.is_file() else ""
            raise RuntimeError("container broker exited unsuccessfully" + (": " + detail if detail else ""))
