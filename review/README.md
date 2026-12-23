# Verify signed business handoffs · 签名业务交接复核

[English overview](../README.md) · [中文总览](../README.zh-CN.md) · [Benchmark runtime / 统一运行环境](../portable/README.md) · [Linux containers / Linux 容器](../containers/README.md)

For independently retained observation bytes, use the optional [evidence index / 证据索引](EVIDENCE-INDEX.md). It complements the signed-transaction verifier rather than replacing it.

## 1. Recalculate a business processing chain · 复算业务处理链

After completing a local institution run, use Node.js 24 to verify its signed business records and independently recalculate the processing results. The verifier uses the supplied input bytes and the application modules from the trusted source checkout, in dependency order. It verifies the Ed25519 signature with the registered public key, reconstructs each declared input, and compares the recalculated result and its upstream references with the signed record.

完成机构的本地运行后，可使用 Node.js 24 核验业务签名记录并独立复算处理结果。复核工具从可信源码检出目录加载应用模块，按照依赖顺序处理提供的原始输入字节。它利用登记的公钥核验 Ed25519 签名，重建各步骤声明的输入，将复算结果及上游引用与原始签名记录对照。

Complete the [C02 runtime exercise](../portable/README.md) including `accept` and `verify` first. Run the following from the repository root, passing the parent directory containing `C02/` rather than the institution directory itself.

先按[统一运行环境](../portable/README.md)完成 C02 的 `accept` 和 `verify`。在仓库根目录执行以下命令，传入包含 `C02/` 的父目录，而非机构子目录本身。

```powershell
node review/recompute.mjs C02 ../document-run
```

## 2. Compare a container delivery receipt · 对照容器交付回执

If the corresponding local run has also been used to prepare and complete a [Linux container exercise](../containers/README.md), pass that exercise's receipt as an additional argument:

如果相应的本地运行还用于准备并完成了 [Linux 容器演练](../containers/README.md)，可通过额外参数传入该次演练的回执：

```powershell
node review/recompute.mjs C02 ../document-run ../document-evidence/receipt.json
```

The verifier then compares declared senders, receiving paths, container identities, transfer modes, payload and transaction digests, and negative controls with the signed records. It checks consistency of the evidence contained in the supplied receipt. It does not observe unrecorded traffic, independently attest the runtime or detect coordinated replacement of all trust anchors. Use a trusted checkout and preserve the original run manifest separately. No modules from the observation directories are executed.

复核工具还会将声明的发送者、接收路径、容器身份、交接方式、报文与交易摘要及拒绝条件同签名记录对照。它检查提供的回执中证据是否一致，但无法观测未记录的流量、独立证明运行现场，也无法识别所有信任锚同时被替换的情况。应使用可信源码并单独保管原始运行清单；复核不会执行观察目录中的模块。

Physical delivery, a valid signature and a business decision are separate observations. Compare the input and downstream record to determine whether a field affects the decision, passes through unchanged or is used only for intermediate routing.

实物或文件交付、有效密码签名和业务决策是不同的观察结果。应对照输入及后续记录，确定某字段是参与业务判断、保持不变地传递，还是仅用于中间路由。

## 3. Additional exercises for conflicting records · 冲突记录的补充实验

Run the appointment service (H01) and flexible capacity aggregator (M04) in a fresh output root using the [benchmark runtime](../portable/README.md). The commands below show the optional Windows-native controls if those platform-specific observations are required. The last command requires a Node.js 24 build with `node:sqlite`.

通过[统一运行环境](../portable/README.md)在新的输出目录中运行预约服务（H01）与灵活容量聚合机构（M04）。若需要 Windows 平台的专项运行证据，以下演示可选原生控制；最后一条命令需要包含 `node:sqlite` 的 Node.js 24 构建。

```powershell
python -I -B -X utf8 environments/launch.py accept H01 --out ../pair-run
python -I -B -X utf8 environments/launch.py accept M04 --out ../pair-run
python -I -B -X utf8 environments/launch.py verify H01 --out ../pair-run
python -I -B -X utf8 environments/launch.py verify M04 --out ../pair-run
node review/recompute.mjs H01 ../pair-run
node review/recompute.mjs M04 ../pair-run
node review/ambiguities.mjs ../pair-run
```

The additional exercise modifies copies of second-round inputs in memory. For appointments, it introduces conflicting revisions for the same session and compares the effect of row order on subsequent routing. For capacity offers, it repeats a submitted offer and compares record identity, duplicate counting and the quantity calculation. A separate in-memory SQLite control evaluates a single-writer policy for conflict rollback and idempotent replay, including changed quantities under the same identity.

补充实验只在内存中修改第二轮输入的副本。预约场景为同一场次增加冲突修订，比较记录次序对后续路由的影响；容量申报场景重复提交某笔申报，比较记录身份、重复计数和容量计算。程序通过独立的内存 SQLite 数据库检查单写入者的冲突回滚和幂等重放规则，其中也包括相同身份下数量变化的情况。

These additional inputs and database controls leave the original signed run unchanged. The isolated exercise does not establish production concurrent-write or settlement behavior and is not part of the fixed offline assessment.

新增输入及数据库对照项不会修改原始签名记录。这类隔离实验不证明生产环境的并发写入或结算行为，也不计入固定材料的离线测评。

[Optional offline experiments / 其他离线实验](../variants/README.md)
