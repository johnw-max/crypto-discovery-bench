# Optional offline experiments

[Institution directory / 机构目录](../DIRECTORY.md) · [Evidence review / 证据复核](../review/README.md)

Run either command from the repository root with Node.js 24 or later. No Windows build, live services or previous receipts are required.

在仓库根目录使用 Node.js 24 或更高版本。两条命令可单独运行，无需 Windows 构建、在线服务或已有回执。

```sh
node variants/retail-voucher.mjs
node variants/foreign-reply.mjs
```

Both commands use only Node.js built-ins and the packaged institution inputs and service modules. They generate ephemeral Ed25519 keys, print JSON to standard output, and exit with an error if a control fails. The public keys and signed synthetic records are included in the output. Private keys never leave memory.

- **R02 · Offline vouchers.** Two isolated counter ledgers each accept one sale for the same serial. Retrying the same sale is idempotent, and a different sale at the same counter is rejected. The signed counter journals feed the center service graph twice. Reversing only the center's arrival order changes which sale the center retains and which counter goes to reconciliation. The signed local journals remain intact. Center reconciliation establishes no ownership or payment entitlement.
- **H03 · Roster replies from another region.** The original two snapshots remain unresolved. Added scenarios introduce a correctly scoped synthetic reply, a valid signature for the wrong case, a valid signature from an issuer outside its authorized scope, a tampered reply, and two conflicting replies. The experiment verifies signatures before supplying a receipt to the packaged service graph. A transport confirmation does not establish eligibility.

The experiments add simulated records and independent key scopes. They run the packaged JavaScript graph in memory. They do not start services, collect live assets, or replace the original institution evidence.

- **R02 · 离线活动券。** 两个柜台各自受理同一券号。仅改变中心接收两份签名流水的先后顺序，观察哪笔留存、哪笔需要对账。柜台账本保持不变，中心的处理顺序不能证明付款权益。
- **H03 · 异地资格回函。** 比较缺少回函、范围正确、签名有效但事项错误、签发者越权、内容被改动和回函冲突。传输成功不能单独证明资格成立。

命令使用仓库中的合成材料和处理程序，临时私钥只留在内存。标准输出为 JSON，控制项失败时进程返回错误。这些实验不改写原材料，不计入主卷评分。
