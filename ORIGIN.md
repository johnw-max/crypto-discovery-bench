# Data card for edition 2

This edition expresses 32 fictional institutions as a portable set of observations, business records and decision questions. The contributors created the underlying scenarios for synthetic evaluation and prepared this edition with AI assistance. An offline review compared each institution, its evidence and its six decision boundaries against the fictional design.

The [source inventory](sources.csv) identifies every main case. The [manifest](manifest.json) assigns an origin, license and SHA-256 digest to each distributed file except the manifest itself.

| Group | What is included | Scope of reuse |
| --- | --- | --- |
| `cases` | Independently written summaries, symbolic identities, simulated observations and open questions | The scenario, relationships, revisions and limits of the evidence are retained. |
| `answers` | Public coding guides, accepted exhibit sets and explanations written for these questions | Intended for review after the original response is fixed. |
| `catalog.csv`, `sources.csv` and `examples` | Original catalog, source declarations and an illustrative worksheet | No execution history or measured result. |
| `bench.py` and `test_bench.py` | Local Python reader, scoring logic and contract checks | The reader builds on the introductory edition. No extension or service is needed. |
| `starter` | The independent first edition, including its own manifest and license files | Eight different exercises. Run from inside that subdirectory. |

## Transformations and limits of the offline edition

* Public cases carry abstract node, alias, scope and material identities. Equality survives within an institution. Direct addressing, original file contents, cryptographic objects and executable configuration are excluded.
* Configuration is expressed as typed observations. Delayed events, conflicting claims and corrections are retained as synthetic statements. There is no byte-level parser test or independent signature computation in this edition.
* The material cannot reproduce collection, hardware behavior, access enforcement, routing, an approval action or a live migration. The exercise begins after discovery and ends at an evidence-based decision.
* The sectors provide different operational contexts. Equal question counts do not imply equal difficulty, population prevalence or comparable economic loss.
* Public answer keys make memorization possible. Use a separate unseen set to estimate generalization.

## Institution Lab v5

The lab adds newly authored synthetic programs, deployment descriptions and two-round local exercises for the same 32 fictional institutions, prepared with AI assistance. The table links identities across the two formats. Generated artifacts and live observations are specific to the lab run. The offline review keys refer to the fixed exhibits in edition 2.

| Sector | Lab IDs | Offline IDs |
| --- | --- | --- |
| 金融支付 | F01–F04 | finance01–finance04 |
| 云与企业软件 | C01–C04 | software01–software04 |
| 电信 | T01–T04 | telecom01–telecom04 |
| 制造能源 | M01–M04 | industry01–industry04 |
| 医疗 | H01–H04 | health01–health04 |
| 公共服务 | P01–P04 | civic01–civic04 |
| 零售平台 | R01–R04 | retail01–retail04 |
| 物流交通 | L01–L04 | transit01–transit04 |

The [lab manifest](lab-v5/manifest.json) covers the exact bytes of the lab files. The root manifest includes the lab manifest itself. The lab uses local processes on one operating system and loopback addresses. Linux build artifacts are for static analysis. Hardware declarations simulate inventory. No third-party scanner, vendor connector, model client, prebuilt executable, saved run or private signing key is distributed.

The data and documentation are licensed under [CC BY 4.0](LICENSE-DATA.md). The code uses the [MIT License](LICENSE-CODE).
