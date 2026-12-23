# Optional offline experiments · 补充离线实验

[English overview](../README.md) · [中文总览](../README.zh-CN.md) · [Institution directory / 机构目录](../DIRECTORY.md) · [Evidence review / 证据复核](../review/README.md)

These exercises extend two business scenarios with additional synthetic signed records. They examine how cryptographic validity, authority, record identity and processing order relate to business decisions. Run either command independently from the repository root using Node.js 24 or later. No Windows build, active services or prior runtime receipts are required.

这两项实验通过额外的合成签名记录扩展两个业务场景，观察密码签名的有效性、签发权限、记录身份及处理顺序如何影响业务判断。在仓库根目录使用 Node.js 24 或更高版本即可单独运行任一命令，无需 Windows 构建、在线服务或已有运行回执。

```sh
node variants/retail-voucher.mjs
node variants/foreign-reply.mjs
```

## Offline campaign vouchers (R02) · 离线活动券

Two isolated counter ledgers receive a sale using the same voucher serial. Each creates a signed journal containing the original entry, an identical retry and a different sale at the same counter. The center verifies each journal against the corresponding counter's public key and compares reconciliation when the arrival order changes. The local signed records remain unchanged. A validated counter journal establishes record integrity and attribution; the center's reconciliation alone does not establish ownership or payment entitlement.

两个独立柜台账本分别接收使用相同券号的交易，各自生成签名流水，记录原始交易、同笔交易重试及同柜台的另一笔交易。中心使用对应柜台的公钥核验流水，并比较接收先后顺序变化时的对账处理。柜台原始签名记录保持不变。经过核验的柜台流水能够支持记录完整性与来源归属的判断，但中心对账本身不能证明所有权或收款权益。

## Cross-region eligibility replies (H03) · 异地资格回函

The exercise introduces synthetic replies with different case identifiers, authorities and statuses. It checks the Ed25519 signature and whether the issuing authority covers the reply's district and month before passing it to the existing processing graph. The case identifier is then matched in the business processing. Further controls compare tampered or conflicting replies. Successful network or document delivery, signature validation and business eligibility are separate observations.

实验引入包含不同业务事项、签发身份及状态的合成回函。在交给既有处理流程前，核验 Ed25519 签名，并检查签发者的授权范围是否覆盖回函所对应的地区和月份；随后在业务流程中匹配完整的事项标识。其他对照项用于比较被篡改或相互冲突的回函。网络或文档交付成功、签名验证通过以及资格成立是不同的观察结果。

## Execution boundaries · 运行边界

Both commands use Node.js built-ins and the original institution inputs and processing modules. They generate ephemeral Ed25519 keys and emit JSON to standard output, including the public keys and signed synthetic records. A failed control causes the process to exit with an error. Private keys remain in memory.

两条命令均使用 Node.js 自带模块及原有机构输入、处理模块。程序生成临时 Ed25519 密钥，在标准输出中以 JSON 格式提供公钥和合成签名记录；对照项检查失败时进程返回错误。私钥只留在内存中。

The processing executes in memory without starting services, collecting live assets or modifying original institution evidence. These are independent learning exercises and do not contribute to the fixed offline evaluation score.

处理过程在内存中执行，不启动服务、不采集现场资产，也不修改原有机构证据。这些独立练习不计入固定离线测评的得分。
