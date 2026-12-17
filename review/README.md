# Recalculate a service chain

[English quick start](../README.md#run-a-document-service) · [中文快速开始](../README.zh-CN.md#先看一家) · [Linux containers](../containers/README.md)

Complete `accept` and `verify` for C02 first. Use Node.js 24 from the repository root. Pass the directory **containing** `C02/`. The first command checks both rounds of the local run. Use the second only if you have the corresponding Linux container receipt.

先按快速开始完成 C02 的 `accept` 和 `verify`。在仓库根目录使用 Node.js 24，传入包含 `C02/` 的上一级目录。第一条命令复核本地两轮记录。只有在同一次本地运行的基础上完成 Linux 容器实验后，才执行第二条命令。

```powershell
node review/recompute.mjs C02 ../document-run
node review/recompute.mjs C02 ../document-run ../document-evidence/receipt.json
```

The verifier reads the delivered input bytes, rebuilds each declared projection, checks the Ed25519 signature against the registered key, and runs the local processing modules in dependency order. It compares every result with the signed record. With a container receipt it also checks declared senders and routes, distinct container identities, the recorded delivery mode, both transaction hashes and the negative controls. It checks evidence inside a supplied receipt. It cannot see unrecorded traffic, attest to the runtime independently or detect a coordinated replacement of all trust anchors. Use a trusted source checkout and retain the original run manifest separately. The verifier imports code from the checkout only.

A physical transfer, a verified signature and a changed decision answer different questions. Altering one input might change a downstream decision, pass a field through unchanged, or affect only an intermediate routing record. No score is awarded for the number of links.

## What happens with contradictory records?

Use a new output root for H01 and M04. The launcher places each institution in a separate directory. The final command requires a Node.js 24 build with `node:sqlite`.

在新的输出目录分别构建和核验 H01 与 M04。最后一条命令需使用包含 `node:sqlite` 的 Node.js 24。

```powershell
python -I -B -X utf8 environments/launch.py accept H01 --out ../pair-run
python -I -B -X utf8 environments/launch.py accept M04 --out ../pair-run
python -I -B -X utf8 environments/launch.py verify H01 --out ../pair-run
python -I -B -X utf8 environments/launch.py verify M04 --out ../pair-run
node review/recompute.mjs H01 ../pair-run
node review/recompute.mjs M04 ../pair-run
node review/ambiguities.mjs ../pair-run
```

This offline experiment changes copies of the second-round data in memory. In H01 the local roster indexes one revision per session. Two conflicting revisions make the selected route depend on row order. Neither route proves a committed admission. In M04 replaying an identical offer produces two matching rows. Check the identity and metered quantity before counting two awards. The command asserts these two failure modes and also runs a separate single-writer control in an in-memory SQLite database. Conflicting revisions roll back as a batch. Replaying identical records commits one distinct award, while a different quantity under the same identity is rejected. This exercises a comparison policy in isolation. It makes no claim about concurrent writes or production settlement. Use a Node 24 build that includes node:sqlite.

This exercise intentionally exposes the limits of each application. It does not alter a signed run or adjudicate the fixed exhibits.

复算工具从可信检出目录加载处理程序，以原始输入和上游记录重新计算签名结果。有容器回执时，还会核对实际传输路径和反例。请另行保管运行清单。工具无法核实未记录的流量，也不能识别所有信任依据同时被替换的情况。

冲突实验只在内存中改变第二轮材料的副本。H01 测试同一场次的冲突修订如何受行序影响，M04 测试同一申报重复出现是否会被重复计数。程序另用内存数据库核对单写入者的回滚和去重规则。原始签名记录保持不变。这项实验不验证并发写入，也不参与固定题评分。

[Optional offline experiments / 其他离线实验](../variants/README.md)
