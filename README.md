# Crypto Discovery Benchmark

[Browse institution guides](#institution-guides-by-sector) · [Run an environment](portable/README.md) · [Fixed assessment](evaluation/README.md) · [Sample Bank](docs/reference/SampleBank.EN.md) · [简体中文](README.zh-CN.md)

The benchmark provides locally runnable fictional environments modeled on the business structures of different types of institutions. It is intended for teams preparing for post-quantum cryptography (PQC) migration: first identify where cryptography is used and which business activities it protects, then understand the systems, constraints and verification steps involved in changing algorithms, certificates, keys and protocols.

## Benchmark overview

The benchmark covers **8 sectors, 32 fictional institutions and 254 business systems**. Each sector contains four institutions, each with its own business context, system relationships, technical materials and exercise scenario. A separate Sample Bank reference environment introduces common cryptographic discovery cases through banking workflows.

The diagram shows how the benchmark is organized. Each institution has a technical guide, a runnable simulation and fixed assessment materials. Live observation and fixed-evidence assessment are two complementary ways of using it.

![Overview Structure](docs/assets/guide-overview-structure.svg)

## Institution environments and technical materials

Each institution's guide begins with the business relationships and describes system responsibilities, business handoffs and the actual role of cryptographic assets. Depending on the institution's layout, the environments contain the following materials:

| Material type | What can be observed and checked |
| --- | --- |
| Business systems and deployment information | System responsibilities, hosts, service endpoints, trust relationships, handoffs and shared assets |
| Cryptographic assets | TLS certificates and copies, SSH public keys and pinned fingerprints, digital signatures, key usage, hardware security module (HSM) inventories and communications protocol configuration |
| Software implementation | JavaScript, Python, Go, Java and other application source code, configuration files, and programs and native modules that can be built locally |
| Business and governance materials | Registers, receipts, signed messages, business authorization, long-term retention requirements and processing rules |

These materials reflect the design of each synthetic environment. HSM records are simulated inventories, not evidence of actual hardware deployment. Hosting two services on the same machine, sharing a certificate and making a request from one service to another are three distinct relationships; an algorithm named in a configuration file is not by itself evidence of active business use. An online service may still present a certificate after its file is removed, and the same public key may appear in certificates from different issuers. Check certificate identity, public-key identity and actual usage separately. For signed handoffs, verify what the signature covers and whether the recipient completed the corresponding business operation.

For example, the Regional Collaborative Document Platform (C02) has two service names that share a TLS endpoint. Record the certificate presented by each service and compare the observations across the two rounds. Whether the receiving party accepted a particular document version requires a separate check of its business records.

## Two ways to use the benchmark

### Run a simulated environment and collect your own evidence

Each institution provides two observation points for investigating changes in asset inventories, certificates, application configuration and business handoffs. Choose an institution with a relevant business context, read its guide, and follow its setup instructions to launch the local environment. Collect files and local service information within the authorised scope for each round. Record the round, node, port and hostname requested through the TLS Server Name Indication (SNI) extension; the same address and port may present different certificates for different requested hostnames. Preserve the two sets of observations separately, and compare differences alongside the business materials.

The repository distributes the institution environments and scenario runner as source, without generated executables or private keys. All 32 institutions run independently through the [benchmark runtime](portable/README.md), a common Linux amd64 container for hosts with a compatible Docker Linux engine. The base-environment container workflow has been verified on a Windows x64 host; Apple Silicon requires compatible amd64 emulation and has not been independently tested. The [multi-container delivery guide](containers/README.md) describes optional isolated-network exercises. The specialist entry covers the additional workflows: 28 run inside the common container, and the four finance multi-container workflows use the host command with a trusted local Linux engine and preinstalled role images. Platform-specific controls are documented separately. For product-neutral remote access, use the [remote collection quick start](containers/REMOTE-SCAN.md#remote-collection-quick-start) to launch one released institution, obtain a live machine-readable connection manifest, and connect your own authorized collector. Detailed reference evidence is retained separately for comparison. The host launcher uses the common Linux preparation runtime; it does not require a product-specific adapter. The [detailed remote scanning profiles](containers/REMOTE-SCAN.md) cover alternative access and independent reference observation.

Collect only the authorized nodes, files and endpoints within the selected observation window and collection profile. The default container uses loopback endpoints; external collection must use an expressly authorized profile. Do not follow unrelated addresses from configuration files. Preserve observations before consulting the organizer's materials. The public benchmark provides simulated environments and exercise materials but does not include a cryptographic discovery tool. Use your own collector; environment self-checks and runtime receipts help validate the simulation.

### Assess decisions using fixed evidence

The 32 institutions also have **192 fixed questions**: 54 discovery questions and 138 questions that require further judgment using business evidence. They cover cryptographic inventory, system attribution, dependency identification, asset and system risk, engineering recommendations, and migration planning.

The fixed assessment uses predefined exhibits so that conclusions can be compared under consistent conditions. Each institution has six questions, and a question belongs to only one evidence level. The original fixed-question files contain both evidence levels. For independent assessment, provide discovery evidence separately and save the responses before supplying the combined view with additional business exhibits. Consult the review guide only after the responses are final. The exhibits and public review guides are in Chinese. The data contract and command line are in English. The offline tool requires only Python 3.10 or later, without deploying an institution.

The assets covered by live collection and the cryptographic mechanisms actually used need separate live verification. The two approaches can be used independently.

## Sample Bank reference environment

Sample Bank models typical banking activities, showing the relationships among customer channels, internal business systems, cryptographic services, code, certificates and keys. You can load the pre-populated Sample Bank assets in Qubit Zero. If you have obtained the separate simulated deployment package, follow its deployment instructions to start the environment and perform a live scan. The public benchmark repository does not include the standalone Sample Bank deployment package. Each of the 32 benchmark institutions has its own setup guide and can be run independently. Sample Bank is a separate reference, not part of the 32 institutions or 192 fixed questions.

## Choose an institution

The institution guides below are grouped by sector for exploring business context and cryptographic assets. Each guide describes the systems, technical materials and exercise. The separate technical directory pairs each institution’s local environment ID with its fixed assessment ID. For example, use C02 for the local document platform and software02 for its fixed questions.

## Institution guides by sector

### Finance and payments

- [Bank Integrating Two Operations After a Merger (F01)](docs/institutions/F01/F01.EN.md)
- [Multichannel Payment Acquirer (F02)](docs/institutions/F02/F02.EN.md)
- [Two-Leg Securities Settlement Institution (F03)](docs/institutions/F03/F03.EN.md)
- [Insurance Underwriting and Claims Institution (F04)](docs/institutions/F04/F04.EN.md)

### Cloud and enterprise software

- [Multichannel Software Publisher (C01)](docs/institutions/C01/C01.EN.md)
- [Regional Collaborative Document Platform (C02)](docs/institutions/C02/C02.EN.md)
- [Cross-Organization Identity Federation (C03)](docs/institutions/C03/C03.EN.md)
- [Regional Regulatory File Custody Service (C04)](docs/institutions/C04/C04.EN.md)

### Telecommunications

- [Fibre Access and Wholesale Interconnect Operator (T01)](docs/institutions/T01/T01.EN.md)
- [Cross-network Roaming Interconnect and Settlement Provider (T02)](docs/institutions/T02/T02.EN.md)
- [Managed Enterprise Private Network Operator (T03)](docs/institutions/T03/T03.EN.md)
- [Dual-Region Mobile Data Operator (T04)](docs/institutions/T04/T04.EN.md)

### Manufacturing and energy

- [Dual-Line Precision Parts Manufacturer (M01)](docs/institutions/M01/M01.EN.md)
- [Grouped Electricity Metering and Billing Institution (M02)](docs/institutions/M02/M02.EN.md)
- [Dual-Line Testing and Delivery Registration Plant (M03)](docs/institutions/M03/M03.EN.md)
- [Flexible Capacity Aggregator (M04)](docs/institutions/M04/M04.EN.md)

### Healthcare

- [Multi-Campus Outpatient Appointment Center (H01)](docs/institutions/H01/H01.EN.md)
- [Medical Digital Archive Custodian (H02)](docs/institutions/H02/H02.EN.md)
- [Interregional Health Coverage Eligibility Office (H03)](docs/institutions/H03/H03.EN.md)
- [Regional Healthcare Referral Collaboration Center (H04)](docs/institutions/H04/H04.EN.md)

### Public services

- [Regional Licensing Office (P01)](docs/institutions/P01/P01.EN.md)
- [Public Archives Access Agency (P02)](docs/institutions/P02/P02.EN.md)
- [Public Library Transfer Centre (P03)](docs/institutions/P03/P03.EN.md)
- [Public Procurement Submission Center (P04)](docs/institutions/P04/P04.EN.md)

### Retail platforms

- [Merchant Revenue Sharing and Channel Clearing Platform (R01)](docs/institutions/R01/R01.EN.md)
- [Retail Chain Accepting Offline Campaign Vouchers (R02)](docs/institutions/R02/R02.EN.md)
- [Cross-Region Fresh Food Fulfillment Network (R03)](docs/institutions/R03/R03.EN.md)
- [Collectibles After-Sales and Third-Party Appraisal Platform (R04)](docs/institutions/R04/R04.EN.md)

### Transport and logistics

- [Multi-Carrier Bill of Lading Handover Agency (L01)](docs/institutions/L01/L01.EN.md)
- [Reusable Crate Network for Flower Deliveries (L02)](docs/institutions/L02/L02.EN.md)
- [Interstation Ticket Clearing Agency (L03)](docs/institutions/L03/L03.EN.md)
- [Two-Zone Parcel Transit and Daily Settlement Center (L04)](docs/institutions/L04/L04.EN.md)

[Sample Bank reference](docs/reference/SampleBank.EN.md) · [Find an environment or assessment case](DIRECTORY.md) · [Optional scenario exercises](scenarios/README.md) · [Benchmark runtime](portable/README.md) · [Fixed questions](evaluation/README.md) · [简体中文](README.zh-CN.md)

[Code license](LICENSE-CODE) · [Data and documentation license](LICENSE-DATA.md)
