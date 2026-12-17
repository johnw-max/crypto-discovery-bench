# Institution directory

Choose the short ID for the local runner or the linked ID for the offline case. The two formats use the same fictional institution. The offline case has fixed exhibits, while each live build creates new keys, certificates and observations.

| Sector | Institution | Local ID | Offline case |
| --- | --- | --- | --- |
| 金融支付 | 合并过渡期银行 | F01 | [finance01](evaluation/cases/finance01.json) |
| 金融支付 | 多渠道收单机构 | F02 | [finance02](evaluation/cases/finance02.json) |
| 金融支付 | 双腿证券交割机构 | F03 | [finance03](evaluation/cases/finance03.json) |
| 金融支付 | 保险承保与理赔机构 | F04 | [finance04](evaluation/cases/finance04.json) |
| 云与企业软件 | 多渠道软件发行方 | C01 | [software01](evaluation/cases/software01.json) |
| 云与企业软件 | 分区协作文档平台 | C02 | [software02](evaluation/cases/software02.json) |
| 云与企业软件 | 跨机构身份联邦服务 | C03 | [software03](evaluation/cases/software03.json) |
| 云与企业软件 | 分区监管文件托管服务 | C04 | [software04](evaluation/cases/software04.json) |
| 电信 | 光纤接入与批发互联运营商 | T01 | [telecom01](evaluation/cases/telecom01.json) |
| 电信 | 跨网漫游互联结算服务商 | T02 | [telecom02](evaluation/cases/telecom02.json) |
| 电信 | 企业专网托管运营商 | T03 | [telecom03](evaluation/cases/telecom03.json) |
| 电信 | 双区移动数据运营商 | T04 | [telecom04](evaluation/cases/telecom04.json) |
| 制造能源 | 双线精密零件制造厂 | M01 | [industry01](evaluation/cases/industry01.json) |
| 制造能源 | 分组电力计量结算机构 | M02 | [industry02](evaluation/cases/industry02.json) |
| 制造能源 | 双线化验与交付登记工厂 | M03 | [industry03](evaluation/cases/industry03.json) |
| 制造能源 | 灵活容量聚合申报机构 | M04 | [industry04](evaluation/cases/industry04.json) |
| 医疗 | 多院区预约服务中心 | H01 | [health01](evaluation/cases/health01.json) |
| 医疗 | 医疗数字档案保管机构 | H02 | [health02](evaluation/cases/health02.json) |
| 医疗 | 跨地区参保资格服务处 | H03 | [health03](evaluation/cases/health03.json) |
| 医疗 | 区域医疗转介协作中心 | H04 | [health04](evaluation/cases/health04.json) |
| 公共服务 | 区域许可服务机构 | P01 | [civic01](evaluation/cases/civic01.json) |
| 公共服务 | 公共档案利用机构 | P02 | [civic02](evaluation/cases/civic02.json) |
| 公共服务 | 公共图书馆联合调拨中心 | P03 | [civic03](evaluation/cases/civic03.json) |
| 公共服务 | 公共交易材料受理中心 | P04 | [civic04](evaluation/cases/civic04.json) |
| 零售平台 | 商户分账与渠道清分平台 | R01 | [retail01](evaluation/cases/retail01.json) |
| 零售平台 | 离线活动券连锁门店 | R02 | [retail02](evaluation/cases/retail02.json) |
| 零售平台 | 生鲜跨区履约网络 | R03 | [retail03](evaluation/cases/retail03.json) |
| 零售平台 | 藏品售后与第三方鉴定平台 | R04 | [retail04](evaluation/cases/retail04.json) |
| 物流交通 | 多承运人提单交接代理 | L01 | [transit01](evaluation/cases/transit01.json) |
| 物流交通 | 花材周转箱履约网络 | L02 | [transit02](evaluation/cases/transit02.json) |
| 物流交通 | 跨站联程客票清分机构 | L03 | [transit03](evaluation/cases/transit03.json) |
| 物流交通 | 双区转运日结中心 | L04 | [transit04](evaluation/cases/transit04.json) |

## What to observe

1. Record the round and selected scope. Keep the node, port and service name together. Two names can negotiate different certificates at the same port.
2. Inspect the selected deployed node files, software and repositories. Preserve repository and host boundaries. Do not follow addresses in configurations, comments, inventories or historical material.
3. Compare services with the inventory and the interviews available at that time. Mark missing scope separately from verified absence. Treat repeated hardware records as claims from different sources.
4. Save the tool output outside this checkout. Only then open organizer material. Compare service identity, delivered bytes and verification records with the round's actual state. A successful run validates fixture behavior, not the tool's conclusions.

| Organizer evidence | What it can establish |
| --- | --- |
| scope.json and volumes.json | Authorized observations and retained material |
| technical/readback.json | Service routing, signature checks and native module state |
| exchange and operation records | Handoff, integrity and the boundaries of a signed statement |
| Container receipt.json | Isolated roles, per-round traffic, negative controls and cleanup |

Each institution deploys thirteen repository directories. Two cover publication and receipt, eight hold the individual processing steps and three supply common services. Count the service framework once when comparing implementations. The local worker signs the delivered input digest, parent digests, role, round and output. The [recalculation tool](review/README.md) reads these bindings and recomputes the graph.

Observe a change from more than one place. A certificate can disappear from a file view while the service still presents it. A new issuer can sign a certificate over an unchanged public key. Neither event determines whether a particular business action was approved. SSH public keys and pins are file evidence only. Hardware inventories contain no device operations.

For independent collection, withhold the service graph, role identities, technical receipts, transaction envelopes and fixed answer key. Select only the current round's authorized inputs and deployed materials.

## Provenance

The contributors created the fictional institutions, source programs, observations, questions and review guides with AI assistance. The environments and container runner are distributed as source. No generated executable, service history, run output or private key is included. See the [offline data card](evaluation/ORIGIN.md) for transformation and scoring limits.

The [file manifest](manifest.json) records the SHA-256 digest, origin and license for each published file except itself. [Code](LICENSE-CODE) · [Data and documentation](LICENSE-DATA.md)
