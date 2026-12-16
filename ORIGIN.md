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

## Transformations and limits

* Public cases carry abstract node, alias, scope and material identities. Equality survives within an institution. Direct addressing, original file contents, cryptographic objects and executable configuration are excluded.
* Configuration is expressed as typed observations. Delayed events, conflicting claims and corrections are retained as synthetic statements. There is no byte-level parser test or independent signature computation in this edition.
* The material cannot reproduce collection, hardware behavior, access enforcement, routing, an approval action or a live migration. The exercise begins after discovery and ends at an evidence-based decision.
* The sectors provide different operational contexts. Equal question counts do not imply equal difficulty, population prevalence or comparable economic loss.
* Public answer keys make memorization possible. Use a separate unseen set to estimate generalization.

The data and documentation are licensed under [CC BY 4.0](LICENSE-DATA.md). The code uses the [MIT License](LICENSE-CODE).
