# Crypto Discovery Benchmark

[简体中文](README.zh-CN.md) · [Institution directory](DIRECTORY.md) · [Scoring rules](evaluation/FORMAT.md)

Explore **32 fictional institutions in eight sectors**. Trace a certificate from a file to a running service, match a compiled program to its source and check which operations a signed record actually covers. Each institution has a two-round environment and a separate set of six questions based on fixed evidence.

| Task | Start here | Requirements |
| --- | --- | --- |
| Trace a transaction across systems | [Two-round scenarios](scenarios/README.md) · [Choose an institution](DIRECTORY.md) | Windows x64. The four finance scenarios also use a local Linux engine. |
| Collect from a running institution | [Local environments](environments/README.md) · [Optional Linux topology](containers/README.md) | Windows x64 toolchain below. The Linux exercise also needs a local Docker engine. |
| Answer and score 192 questions | [Offline evaluation](evaluation/README.md) | Python 3.10+ with the standard library |
| Verify a signed handoff | [Evidence review](review/README.md) | Node.js 24 and a completed local run |
| Test conflicting records or changes in arrival order | [Offline experiments](variants/README.md) | Node.js 24, no build or prior run |

Run the commands below from the repository root. The examples use the same document platform, `C02` for the live environment and `software02` for the fixed case. The [directory](DIRECTORY.md) pairs the IDs. Most case materials are in Chinese.

## Run a document service

Two service names share a TLS address. Does your collector retain both identities? Compare the certificates across two rounds. Check separately whether the recipient accepted a document revision.

Use a short checkout path and fresh output directories outside it. The Windows reference setup uses Python 3.14, Node.js 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1. Place these on `PATH` or supply trusted tool paths as described in the [local guide](environments/README.md). The build checks the [Go and Zig executable hashes](environments/build_local.py). No toolchain is bundled or downloaded.

**Check the environment.** This builds the programs, runs both rounds, stops the services and verifies the saved evidence. It does not invoke a collector.

```powershell
python -I -B -X utf8 environments/launch.py list
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

**Collect your own observations.** Start a separate run that pauses for inspection.

```powershell
python -I -B -X utf8 environments/launch.py start C02 --out ../document-live
```

At each `READY`, use only the current round’s authorized files and loopback endpoints in `scope.json`. Preserve the requested service name (SNI). Enter `next` after round one and `reset` after round two. Keep [organizer evidence](DIRECTORY.md#what-to-observe) separate from the collector.

For isolated hosts, [prepare the Linux containers](containers/README.md) from a completed Windows run. The runner creates new transport credentials and transfers the signed records. It publishes no host ports. Use `--pause` for a single case to inspect both rounds.

## Try a decision without building anything

For the fixed case, determine how the document and recovery paths should be classified. Save the first response before sharing the additional business evidence.

```powershell
python -B -X utf8 evaluation/bench.py validate
python -B -X utf8 evaluation/bench.py show software02 --level discovery
python -B -X utf8 evaluation/bench.py show software02 --level combined
```

The first view asks discovery questions. The second adds business exhibits and asks the remaining questions. Across the full set, **54 + 138 = 192** questions cover inventory and attribution, dependencies, asset risk, system risk, engineering recommendations and migration planning.

A reviewer records decisions and cited exhibits in a worksheet. The [scorer](evaluation/README.md) checks both against the published key for the fixed exhibits. Missing answers stay in the total. Keep the key separate until responses are final. The [eight starter exercises](evaluation/starter/README.md) are scored separately.

## Trace a transfer

After the local run, recalculate both rounds of the eight processing steps. Compare each result with its signed record.

```powershell
node review/recompute.mjs C02 ../document-run
```

The [review guide](review/README.md) also explains how to check a Linux receipt. For a smaller experiment, [reverse the arrival order of two store journals or substitute a valid reply for the wrong case](variants/README.md).

## Scope

All materials are synthetic. A file, a linked library, a TLS response and a completed transaction support different claims. Leave unobserved activity unknown. Hardware inventories are simulated. The kit includes no discovery product or model client. The offline score does not measure live collection.

[Sources and attribution](DIRECTORY.md#provenance) · [MIT code](LICENSE-CODE) · [CC BY 4.0 data and documentation](LICENSE-DATA.md)
