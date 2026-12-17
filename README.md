# Crypto Discovery Benchmark

**32 fictional institutions across eight sectors.** Test how a discovery tool links source code, compiled software, certificate files and live services. Follow a change through a second round, then check which conclusions the evidence supports.

[中文指南](README.zh-CN.md) · [Institution directory](DIRECTORY.md) · [Scoring guide](evaluation/FORMAT.md)

| What you want to test | Where to start | What you need |
| --- | --- | --- |
| Collect evidence from one running institution | [Local environments](environments/README.md) | Windows x64 and the toolchain below |
| Rebuild the roles on an isolated network | [Linux containers](containers/README.md) | A local environment run, Go and a local Linux container engine |
| Evaluate decisions from fixed exhibits | [Offline evaluation](evaluation/README.md) | Python 3.10+ |

## Run a document service

In **C02**, two names share a TLS address. Can your tool tell when the certificates diverge? Can it distinguish a signature on a stored document from evidence that another service accepted that revision?

Use a short checkout path. Start in the repository root with Python 3.14, Node 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1 on PATH. The Windows build checks the exact [Go and Zig executable hashes](environments/build_local.py). Supply trusted local paths with `--go`, `--zig`, `--node` and `--openssl` if needed. No tools are bundled or downloaded.

```powershell
python -I -B -X utf8 environments/launch.py list
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

This builds the programs, runs two rounds, stops the services and verifies the resulting evidence. To collect your own observations, use a **new** directory and keep the processes running between rounds.

```powershell
python -I -B -X utf8 environments/launch.py start C02 --out ../document-live
```

At `READY`, use only the listed loopback targets in the current round's `scope.json`, preserving the service name. Inspect the deployed repositories, software and selected node files. Type `next` to advance, then `reset` to stop. Keep outputs on your own machine, outside the checkout. Review the [collection boundary](DIRECTORY.md#what-to-observe) before handing anything to a tool.

## Trace a transfer

Each institution has eight additional processing roles. In the document case, follow the signed record from staging to customer acceptance. A verified TLS response identifies a peer at the time of the request. To check which inputs a process received and whether its output can be reproduced, run

~~~powershell
node review/recompute.mjs C02 ../document-run
~~~

The [review guide](review/README.md) shows how to compare the calculation with a Linux run. The container runner transfers and verifies these signed records. Recalculation is a separate local step. Use the Windows launcher for live collection pauses. The Linux exercise advances automatically unless you select --pause for one case. When collecting many cases, limit concurrent jobs to avoid exhausting local ports. Record an interrupted run separately and restart that case in a fresh directory.

For a shorter exercise, [reverse the arrival order of two signed store journals](variants/README.md), or compare a missing regional reply with a correctly signed reply for a different case. Both run offline with Node 24.

## Try a decision without building anything

```console
python -B evaluation/bench.py validate
python -B evaluation/bench.py show finance01 --level discovery
```

The 192 questions cover inventory, dependencies, asset and system risk, engineering and migration planning. Reviewers code decisions and cite exhibits. The [scorer](evaluation/README.md) checks those choices against the published answer key for those exhibits. It does not grade new live observations. Live runs have their own per-run receipts.

## Scope

The materials are synthetic and openly inspectable. Use them for reproducible comparisons and regression tests. Missing observations must stay unknown. A file on disk, a linked library, a service response and a verified transaction support different claims. Hardware inventories are simulated. The kit includes no discovery product or model client. The Linux runner reuses the documents, public trust material and signed packets. It creates new transport credentials. Compare identities and behavior within each run. Do not compare raw TLS fingerprints across runs.

[Source and license notes](DIRECTORY.md#provenance) · [MIT code](LICENSE-CODE) · [CC BY 4.0 data and documentation](LICENSE-DATA.md)
