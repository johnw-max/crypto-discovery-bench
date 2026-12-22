# Crypto Discovery Benchmark

[简体中文](README.zh-CN.md) · [Institution directory](DIRECTORY.md) · [Scoring rules](evaluation/FORMAT.md) · [Choose an institution](#choose-an-institution-by-sector) · [Sample Bank reference](docs/reference/SampleBank.EN.md)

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

## Choose an institution by sector

These guides retain the labels and fields used in this repository. Use the base environment to observe services and files, or the two-round scenario for an industry workflow. Fixed questions have their own IDs.

![Organization](docs/assets/structure.en.svg)

[Sample Bank · teaching reference](docs/reference/SampleBank.EN.md) illustrates registration, delivery and service observations. It is separate from the 32 runnable institutions.

### Finance and payments

| Institution and technical guide | Workflow and materials |
|---|---|
| [Bank integrating two operations after a merger (F01)](docs/institutions/F01/F01.EN.md) | Reporting staff match daily settlement notices to the closing receipt status and settlement response for each batch. |
| [Multichannel payment acquirer (F02)](docs/institutions/F02/F02.EN.md) | An acquirer processes merchant transactions, forwards callbacks through queues, and matches receipts to clearing batches. |
| [Securities settlement provider for cash and asset transfers (F03)](docs/institutions/F03/F03.EN.md) | A securities organization coordinates securities settlement, aligning cash-side and custody-side submission records against cutoff times. |
| [Insurance underwriting and claims provider (F04)](docs/institutions/F04/F04.EN.md) | An insurer runs signing services for claim applications, tying each signing record to its claim through document references. |

### Cloud and enterprise software

| Institution and technical guide | Workflow and materials |
|---|---|
| [Multichannel software publisher (C01)](docs/institutions/C01/C01.EN.md) | Release teams maintain archive manifests and sync mirrors while clients run recovery installs and keep installation records. |
| [Collaborative document platform with regional partitions (C02)](docs/institutions/C02/C02.EN.md) | A regional document service enforces tenant permissions, updates version pointers during edits, and retains document read records. |
| [Cross-organization identity federation (C03)](docs/institutions/C03/C03.EN.md) | The identity service issues employee assertions across applications, so teams can compare workstation caches with application receipts. |
| [Regional custodian of regulated documents (C04)](docs/institutions/C04/C04.EN.md) | Reporting teams submit regulatory files through regional gateways. The delivery bridge checks the format version, selects a regional route and records dispatch. |

### Telecommunications

| Institution and technical guide | Workflow and materials |
|---|---|
| [Fiber access and wholesale interconnection operator (T01)](docs/institutions/T01/T01.EN.md) | Fiber access teams push regional policies to gateways and align provisioning actions with line activation records. |
| [Intercarrier roaming settlement provider (T02)](docs/institutions/T02/T02.EN.md) | Roaming clearing teams group call detail records into batches and reconcile each batch against counterparty confirmations. |
| [Managed private network operator (T03)](docs/institutions/T03/T03.EN.md) | Private-network teams log terminal device operations, check inventory with warehouses, and post usage entries for review. |
| [Mobile data operator serving two regions (T04)](docs/institutions/T04/T04.EN.md) | Mobile network teams compile session records by regional handover batch and compare them against counterparty records for billing. |

### Manufacturing and energy

| Institution and technical guide | Workflow and materials |
|---|---|
| [Precision parts plant with two production lines (M01)](docs/institutions/M01/M01.EN.md) | A parts factory gathers measurements from gauging stations, logs first-article records, and aligns them against quality ledgers. |
| [Electricity metering and settlement service for grouped accounts (M02)](docs/institutions/M02/M02.EN.md) | Electricity metering teams gather per-meter readings, reconcile meter entries by cycle, and produce cycle settlement records. |
| [Two-line testing and delivery registration plant (M03)](docs/institutions/M03/M03.EN.md) | A materials lab issues laboratory reports, checks their time records and logs handoffs in a delivery register. |
| [Flexible capacity aggregator (M04)](docs/institutions/M04/M04.EN.md) | Capacity aggregators accept time-slot declarations, check supplier capacity vouchers, and archive submitted declarations for each interval. |

### Healthcare

| Institution and technical guide | Workflow and materials |
|---|---|
| [Appointment center for multiple hospital sites (H01)](docs/institutions/H01/H01.EN.md) | Outpatient clinics handle card reads and appointment revisions across campuses, tracking schedule changes against campus capacity rosters. |
| [Medical records archive (H02)](docs/institutions/H02/H02.EN.md) | The archive sends a volume manifest for offline reading. Staff compare read records by copy and revision. |
| [Interregional health coverage eligibility office (H03)](docs/institutions/H03/H03.EN.md) | Cross-region insurance teams answer eligibility lookups against roster snapshots and retain receipts returned by participating counterparties. |
| [Regional healthcare referral network (H04)](docs/institutions/H04/H04.EN.md) | Referral coordinators exchange versioned referral records between districts, linking stage logs through registration sequence numbers. |

### Public services

| Institution and technical guide | Workflow and materials |
|---|---|
| [Regional licensing office (P01)](docs/institutions/P01/P01.EN.md) | Regional licensing offices issue permits and publish revocation lists so reviewers can run offline verification checks. |
| [Public archives access service (P02)](docs/institutions/P02/P02.EN.md) | Public archives process patron requests through formal access decisions and record authorised copies in a copy registry. |
| [Public library transfer network (P03)](docs/institutions/P03/P03.EN.md) | The transfer desk issues a pass for a pickup branch. Staff reconcile its revision and cancellation receipts with the hold on that copy. |
| [Public procurement submission center (P04)](docs/institutions/P04/P04.EN.md) | Procurement offices accept bids within submission windows, seal incoming files, and issue matching receipts to bidders. |

### Retail platforms

| Institution and technical guide | Workflow and materials |
|---|---|
| [Merchant revenue sharing and channel clearing platform (R01)](docs/institutions/R01/R01.EN.md) | The daily ledger sends merchant shares and negative entries for approval. Reviewers reconcile these with the receiving desk’s batch record. |
| [Retail chain accepting offline campaign vouchers (R02)](docs/institutions/R02/R02.EN.md) | Retail stores accept and log vouchers offline, then forward store entries to regional teams for reconciliation checks. |
| [Interregional fresh food fulfillment network (R03)](docs/institutions/R03/R03.EN.md) | Fresh-goods teams reserve stock across warehouses, issue release orders, and align handoffs against release time windows. |
| [Collectibles returns and third-party appraisal platform (R04)](docs/institutions/R04/R04.EN.md) | Returns staff log collectible returns, attach appraisal reports, and align each object identifier with warehouse custody records. |

### Transport and logistics

| Institution and technical guide | Workflow and materials |
|---|---|
| [Bill of lading transfer agent for multiple carriers (L01)](docs/institutions/L01/L01.EN.md) | The agent issues bills of lading for several carriers and reconciles each bill with independent custody receipts. |
| [Reusable crate network for flower deliveries (L02)](docs/institutions/L02/L02.EN.md) | Floral cold-chain staff collect logger uploads, check box-seal entries, and match those records against store delivery sign-offs. |
| [Interstation ticket clearing service (L03)](docs/institutions/L03/L03.EN.md) | Transit clearing teams compile ride ledgers against ticket versions and align station submissions against reporting cutoffs. |
| [Daily reconciliation center for two transfer regions (L04)](docs/institutions/L04/L04.EN.md) | The consolidator compares the west zone’s item list with the east zone ledger and registration receipts. |

## Reading the materials

The diagrams use illustrative filenames and a software distribution example. Follow the links in each guide for the actual files, scope and workflow.

![Materials](docs/assets/materials.en.svg)

![Software delivery illustration](docs/assets/software-distribution.en.svg)

![Two-round exercise](docs/assets/workflow.en.svg)

## Scope

All materials are synthetic. A file, a linked library, a TLS response and a completed transaction support different claims. Leave unobserved activity unknown. Hardware inventories are simulated. The kit includes no discovery product or model client. The offline score does not measure live collection.

[Sources and attribution](DIRECTORY.md#provenance) · [MIT code](LICENSE-CODE) · [CC BY 4.0 data and documentation](LICENSE-DATA.md)
