# Remote scanning profiles / 远程扫描配置

The existing Linux runner remains the default. Native observations, preparation, and signed business verification are unchanged. The optional access layer exposes only the current scope of this disposable synthetic institution inside the dedicated internal Docker bridge. It is not an agent or a product-specific integration. An external scanner must perform its own collection and preserve its raw results.

现有 Linux runner 默认流程不变。增加的可选访问层只在当前机构、当前轮次的独占内部 Docker 网络内提供扫描目标。它不是某个产品的专属接口，外部扫描工具需要独立采集、保留原始证据。

## TLS evidence and fidelity / TLS 证据与保真边界

The original source locator (node, DNS name and source port) and the actual current connection locator (address, port and SNI) are distinct. Listener topology is preserved from the observed source: identities sharing one source socket share one runtime address and port, with separate SNI-selected certificate profiles; distinct source sockets remain distinct. The status and archive handlers use their declared HTTP/1.1 application protocol, independently of TLS version and cipher constraints. Preparation binds ordinary TLS profiles to the sealed original listener observations and available public certificate material or pinned source configuration. The Linux fixture synthesizes its own keys and certificates and preserves the supported source key algorithm, key size and curve, service DNS names, certificate/key/issuer reuse and rotation relationships, and measured protocol constraints where the source evidence establishes them. Source observations, configured values, unavailable evidence and independently measured runtime values are distinguished in the detailed reference scope; the collector connection target contains no reference cryptographic answer. A configured TLS group is not a measured negotiated group; an unmeasured or unsupported profile is not silently asserted as equivalent. Runtime versus original certificate digests, key bytes, validity periods and wire-level negotiation can differ. Original public file artifacts remain original evidence, so original-file versus synthesized-live fingerprint equality is not an acceptance criterion without a matching source lineage. Use native source observations when the assessment requires original transport details or platform-specific behavior.

原始源定位（节点、域名和源端口）与当前运行目标（地址、端口和 SNI）是不同概念。运行时保留实测源监听拓扑：共用源监听套接字的身份共用运行地址和端口，并按 SNI 选择不同证书配置；独立源监听端口不会合并。状态与归档服务明确使用其声明的 HTTP/1.1 应用协议，不改变 TLS 版本或密码套件约束。普通 TLS 配置与密封的原始监听观察、可用的公开证书或固定源配置绑定；Linux 环境生成自己的证书和密钥，保留有证据支持的算法、尺寸、曲线、服务名称、证书和密钥及颁发者的复用与轮换关系，以及原始观察所支持的协议条件。详细参考证据区分原始观察、配置值、未知和独立实测运行值；外部扫描连接清单不提供预期密码学答案。配置的群组不等于实际协商群组；未测量或不支持的配置不宣称等价。原始文件证据保持原始字节，重建的在线证书与原始证书的指纹、密钥字节、有效期及具体协商结果可能不同。如需评价原始传输行为或特定平台行为，应使用原始环境观察。

## Remote collection quick start

Use the remote session launcher to select an institution, prepare it with the common Linux toolchain and hold its two collection checkpoints open. The launcher does not require native Go, GCC or OpenSSL on the host, and does not require a product-specific adapter. It needs Python 3.11+ on the host and a trusted local Docker Linux engine. The common preparation runtime is Linux amd64. Windows x64 hosting Linux amd64 is the established base-environment profile; the launcher supports a corresponding local amd64 engine on Linux or Docker Desktop. Apple Silicon requires explicit amd64 preparation emulation, and remains a separate compatibility validation. Native Windows-specific runtime observations are not replaced by this profile.

### 1. Build the local tool images once

From the release checkout, build the common preparation image using the documented pinned toolchain. For the standard SSH profile, build the access layer from a locally available, reviewed Ubuntu 24.04 image (or supply a compatible reviewed local access image with the CLI). These build commands fetch the documented pinned or signed upstream packages only when explicitly invoked. The session launcher never pulls images or installs packages.

    docker build --platform linux/amd64 -f portable/Dockerfile -t crypto-bench-linux:local .
    docker build --pull=false --build-arg BASE=ubuntu:24.04 -f containers/remote-access-base.Dockerfile -t fixture-access-base:local containers

If using a named Docker context, use it consistently for these commands and the following launcher. The launcher resolves and records each exact local image ID before use; optionally supply an expected ID with --prep-image-id or --access-base-id. The network-only profile uses the standard scratch runtime and does not require an access-layer image or SSH key.

### 2. Start the selected institution

Supply only the scanner's disposable OpenSSH **public** authorization key. Use the public half of the key that the independently managed collector will present. The private half never belongs to the benchmark. Replace C02 and the external output directory as needed. Run the same command without --execute for read-only preflight.

    python containers/remote_start.py start --case C02 --out ../C02-remote --public-key ../scanner.pub --execute

Use --context to specify your local Docker engine if not using its default context. For a network-only session, replace --public-key with --profile network. Docker assigns a dedicated isolated bridge by default; a checked dedicated private subnet can be supplied with --subnet when network policy requires it. If Docker cannot allocate a bridge because its default address pools are exhausted, select a private subnet with enough addresses that does not overlap existing Docker networks or host routes, and add --subnet with that CIDR. Do not prune unrelated networks to make room. To restrict SSH to particular materialized roles, repeat --access-role. For the explicitly unverified amd64 preparation emulation path on an ARM64 Linux engine, use --allow-amd64-emulation only after confirming engine compatibility.

The launcher validates release bytes, derives and verifies same-release observations in the common preparation runtime, exports the bound prepared bundle, and calls the standard fixture runner. It retains preparation evidence in a separately labeled named volume; the output folder contains session.json, prepared files and the runtime evidence directory. The preparation volume and exact preparation/export container ownership names and labels are recorded in session.json so complete native preparation records can be retained separately and interrupted owned resources can be identified. An optional --prep-memory-mib limit is available for resource-constrained hosts; no additional preparation memory cap is imposed by default.

The session pauses at each READY checkpoint. Give the independent product collector runtime/target-round-1.json and subsequently runtime/target-round-2.json. These connection manifests provide the dedicated network name, observed private role addresses, named protocol listeners and ports/SNI, permitted SSH user/port and pinned host keys, current authorized read roots/repositories and exclusions, without expected file inventories, material digests or certificate identities. Retain runtime/scope-round-1.json and scope-round-2.json separately for the benchmark operator and independent reference verifier. Each named listener preserves its business DNS name. The connection address, port and SNI are authoritative for the current runtime; the sourceEndpoint record (node, DNS and original port) records its sealed source locator for exact customer-inventory reconciliation. Source ports are not necessarily the runtime ports. A listener can be available for TLS inspection even when its business forwarding route is disabled. Each target commits to the corresponding detailed reference scope digest; the runner records ready and closed snapshots for both. Closed or interrupted targets have no active network or SSH authority. Keep the detailed reference scope and expected evidence out of independent discovery input. The target is a fixture receipt; it is not an external scan claim. Use the current canonical target and scope files only; retained ready snapshots are historical evidence, not access authority. The independent reference launcher checks the owning runner's current checkpoint before and after collection.

### 3. Collect with your own tool

Connect an independently managed scanner to the exact current isolated bridge. Configure the normal collector's standard file/code/protocol mechanisms with the connection target addresses, ports, SSH authorization and host-key information, and limit collection to the authorized paths and endpoints. The SSH file profile is a scoped authorization contract for a cooperating scanner, not a filesystem jail; discovery outside that scope (including runner internals and other-round files) is invalid. The scanner runs in its own environment; it is not required to adopt a particular UID or output schema. In Docker Desktop the Linux VM's bridge is normally not directly routable from the macOS or Windows host; use a compatible isolated scanner container or another expressly authorized network route, not arbitrary host port forwarding.

No manual mock systems or business materials are needed. The benchmark constructs the released synthetic fixture. A product-specific result normalizer is optional for automated comparison or scoring, not for ordinary authorized access.

### 4. Optional independent reference observation

If you want a product-neutral comparison point, build the reusable reference client from the same reviewed local access base. It creates a named non-root identity inside its own client image; the identity does not impose any constraint on other collectors. No packages or credentials are copied into this image.

    docker build --network none --pull=false --build-arg BASE=fixture-access-base:local -f containers/remote-reference-client.Dockerfile -t fixture-reference-client:local containers

While the first checkpoint remains open, use a separate terminal:

    python containers/remote_start.py reference --scope ../C02-remote/runtime/scope-round-1.json --ssh-key ../scanner --out ../C02-reference-round-1.json

Omit --ssh-key for TLS-only reference observations. Use the same local context as the running fixture. The launcher verifies the exact current dedicated bridge and scoped role addresses, records the scope digest, and passes the disposable private key only through local standard input to the isolated reference client, which protects it in a temporary file and never includes it in the receipt. Only the current read-only scope is mounted. The reference client reads declared file hashes and measures actual TLS fingerprints using the existing independent verifier. Its session sidecar records the exact client container ownership identity, image and scope digest, and output digests. It does not run any discovery product or perform application changes.

Retain the product collector's separate receipts and reference output before entering next in the fixture session. At the second checkpoint, repeat using scope-round-2.json, then enter finish. Failed or interrupted scope validation must not be reported as a passing external scan.

### 5. Review and clean up

Compare current-round actual material paths/digests and address/port/SNI/certificate identity against the ready scope and reference results. For runtime changes and business handoffs use the separate native and business receipts. Distinguish unavailable or unsupported material and ordinary negative controls from failed observations; do not count access-layer components as institutional findings. A full institution assessment requires the applicable material/role categories and both rounds; a narrow access smoke or successful fixture READY is insufficient.

The standard fixture runner marks both current target and reference scope closed or interrupted and cleans its own exact resources at completion and preserves its runtime receipts. If the fixture session was interrupted and is no longer running, use the existing containers.py stop command on the recorded runtime directory and original context (see the container guide). The named preparation volume is retained deliberately. Remove it only when the full preparation observations are no longer needed. The following command validates the exact recorded volume and ownership label, checks that it is unused and defaults to a read-only preflight. Add --execute to explicitly delete the retained preparation evidence. Keep the public source checkout and other workloads untouched.

    python containers/remote_start.py cleanup-preparation --session ../C02-remote/session.json

The following detailed profiles and manual commands remain available for operators who already have a prepared bundle, use a native Linux toolchain or need a different access or collection profile.

## 1. Prepare and obtain the scope

Use the existing preparation and verification commands in README.md. A completed Linux native portable observation uses the same sealed source layout as an existing Windows observation; its platform capability boundaries still apply. Do not mix source revisions or evidence across runs. Preparation must succeed before generating a bound scope.

Run the following using Python3 (python on Windows, python3 on Linux/macOS), an absolute path to the prepared folder and a new output folder:

    python3 -B containers/remote_scope.py --prepared /path/to/prepared --out /path/to/new-scope

This produces one JSON per case (32 if all have been prepared). It describes **planned**, not observed, targets, their role, source node, expected current-round paths and SHA-256 digests, repository roots, exact protocol endpoints and source certificate identities. It deliberately omits file bytes, original private material and business answer records. Unmaterialized files and omitted nodes are tracked explicitly rather than marked as absent.

准备目录与原始源环境、观察记录必须同一套版本绑定。先用现有 prepare/verify 完成真实性和摘要核验，再生成计划范围；计划范围不代表已现场扫描。

## 2. Three independent profiles

- Static artifacts: use prepared/observed sealed digests directly. This does not require a live host or SSH.
- Network observation: a live checkpoint supplies role addresses, explicit SNI/ports and runtime certificate fingerprints where verified. An external independent scanner can probe these exact endpoints without sweeping a subnet. Source and Linux regenerated fingerprints are separate fields.
- Authorized host collection (optional): one operator-provided OpenSSH public key enables a disposable non-root account on roles that have current-round files. The manifest specifies the exact current-round read roots and repository paths. A compatible scanner must supply its own private key and collect through the standard OS interface.

The synthetic business data are distinct from access infrastructure. Do not scan the SSH port (2222) as a business service, the SSH host key/configuration, system libraries, tool layer, runner executables, other-round files or collector-upload scratch directory. These are explicit harness exclusions, not cryptographic findings against the institution. A product that discovers out-of-scope components should retain and classify the raw observations separately rather than remove them to improve its score.

三种独立方式分别用于静态材料核对、指定网络端点观测以及可选授权主机文件采集。接入 SSH 端口、SSH 主机密钥、工具层和临时采集器属于测试辅助设施，与当前轮业务材料分开，不作为业务密码资产计分。

## 3. Optional Linux standard SSH access

You need a trusted local Linux image for the engine architecture, containing standard OpenSSH server/client, Python, shell utilities, and account tools. The default scratch runner does not need these packages.

A supplied example Dockerfile is for a reviewed local Ubuntu 24.04 base. It fetches packages through the distro's configured signed package repositories when explicitly built; the existing runner otherwise never pulls images. First review the exact locally available base digest, then build a separate access image:

    docker image inspect ubuntu:24.04 --format '{{.Id}}'
    docker build --pull=false --build-arg BASE=ubuntu:24.04 -f containers/remote-access-base.Dockerfile -t fixture-access-base:local containers
    docker image inspect fixture-access-base:local --format '{{.Id}}'

Keep the exact returned sha256 image ID. The optional access profile caps selected access roles at 128 MiB each; other roles retain the regular runner limits. For an initial narrow validation, repeat --access-role publisher --access-role receiver (or other exact planned roles); leave it unset to authorize all materialized roles. The runner uses the original bound scratch role tar as the input and copies only its verified executables into this trusted local tool layer; it does not rewrite the prepared bundle. Derived image IDs, original tar hashes and the base identity are bound in the runtime state. No tool image is fetched automatically. Linux engine permissions, package architecture availability and local resource limits must be checked. Docker Desktop on macOS or Windows routes through its Linux VM; the external scanner needs compatible container-network access, not an assumed direct VM-host route.

Example commands (replace named paths, local context, image ID and checked dedicated subnet):

    python3 -B containers/containers.py run --case C02 --prepared /path/to/prepared --out /path/to/new-run --context desktop-linux --pause --scope --access-base fixture-access-base:local --access-base-id sha256:<exact-id> --access-public-key /path/to/scanner.pub --access-subnet 10.255.240.0/26

The optional private subnet must not overlap any existing Docker networks or host routing. The runner starts access only after the business round is ready and closes it when advancing. At each READY, target-round-1.json or target-round-2.json gives collectors actual current addresses, authorized read roots, named listeners and SSH public host-key fingerprints without expected findings. The separate scope-round-N.json retains the detailed reference file and endpoint evidence for the operator. The operator should verify the external scanner host-key pin. Only a public authorization key is accepted; no private key is copied, no passwords, forwarding, root login, host port publishing or bind mounting are enabled. The root filesystem is read-only; a small executable tmpfs allows standard scanners to upload and remove a helper. The authorized account shares the disposable fixture UID, so scope is an explicit authorization boundary rather than a hardened untrusted-client sandbox. Use only trusted scanners and no state-changing commands; the runner validates the current sealed files again after closing access.

The augmented runner also performs independent TLS handshakes to each exact SNI/IP/port without doing business HTTP requests or sweeping ranges; it measures actual cert fingerprints and TLS metadata, not trust-store validation. The receipt confirms that this benchmark observed these targets, not that a third-party product scanned them. Current connection targets and reference scopes become closed or interrupted when the checkpoint is released (including explicit cleanup of an interrupted session). The immutable target-round-N.ready.json and scope-round-N.ready.json are historical snapshots. Their SHA-256 digests are linked from the runtime receipt; retain independent external scan evidence from the ready window before sending next/finish. Access closure records summarize matched OpenSSH authentication log events and the log digest by role. Authentication events do not prove material collection, an external tool identity, or product quality.

Only the dedicated bridge can reach these roles. An already isolated local scanner container may be connected to this exact bridge for the test window; never join a production service or untrusted container. Detach or remove only the scanner's own test container before the fixture runner cleans up. The runner's pre-existing stop command remains available to clean its exact recorded resources after interruption. It does not remove the operator-supplied base image.

授权访问只在当前轮暂停窗口开放。外部扫描器需使用自己的公私钥、独立容器和明确的材料/业务端点范围；不开放宿主机端口，不要求 root 登录。未授权角色或其他轮材料不应纳入评分。

## 4. Independent reference observations

Verify sealed static file digests independently of the runtime:

    python3 -B containers/remote_verify.py static --scope /path/to/scope/C04.json --prepared /path/to/prepared/C04 --out /path/to/new-static-receipt.json

While a live checkpoint remains open, run the independent reference client from an isolated scanner environment which already has authorized reachability to the dedicated bridge, not from a production network. Its operator-owned private key remains with that client:

    python3 -B containers/remote_verify.py live --scope /path/to/scope-round-1.json --ssh-key /path/to/operator-key --out /path/to/new-live-receipt.json

Use the current scope-round-N.json while the live runner is held at READY; do not reconnect using a historical ready snapshot after the bridge has closed. Omit --ssh-key for network-only reference observation. The CLI restricts itself to explicit private addresses, named SNI/ports and manifest paths; it performs ordinary TLS handshakes and optional host-key-pinned SSH file digest reads. It expects Linux standard shell utilities on the targets. An unmeasured expected certificate remains incomplete, not a pass. A network-only invocation with no declared endpoints returns INCOMPLETE (no observations); an SSH-only invocation may pass when its authorized files are independently read and matched. Results are separate from any product-specific collection and scoring.

独立参考工具的静态检查只读取已验证的准备文件；现场检查在 READY 期间使用当前 scope 文件，按指定 SNI/端口取证以及可选 SSH 逐文件核对摘要。关闭或中断的范围不得继续使用。

For byte-level traceability, the optional [evidence index / 证据索引](../review/EVIDENCE-INDEX.md) binds the release, current round scope, independent input/output and receipt copies to a reviewer-held digest. It is separate from a scan result and cannot authenticate a scanner's claims.

## 5. Comparison and acceptance

Capture the external tool's raw records, its authorization/scan scope, timestamps, endpoint address/SNI/port, public key/certificate identities and reported file identifiers. Compare the actual runtime cert fingerprint and approved path/digest against the ready manifest. Preserve missing/unsupported observations explicitly, and distinguish configuration, available files, observed protocols, static code and live cryptography. A two-role proof or successful internal business receipt does not demonstrate full institution coverage. Repeat each round and institution with the same scope and a separately managed external scanner. Product-specific adapters and evidence belong in their separate private or public adapter project; this fixture supplies the same contract to all tools.

The default scratch mode and an ordinary --pause run continue to work without SSH or a tool base. Add --scope for machine-readable checkpoint scope only. Use the independent portable native runner for direct platform-specific tests; Docker containers run Linux and do not replace Windows-specific native observations.

## 验收范围 / Verified scope

All 32 institutions have source-bound prepared scope maps for both rounds. Representative live verification includes the complete two-round F04 fixture, with independently checked network TLS fingerprints and authorized publisher/receiver file digests. This does not claim that all 32 live fixtures or every third-party product have been externally scanned.

32 家机构均已生成有源证据绑定的双轮准备范围。实际完整双轮示例已独立核验 F04 的指定 TLS 端点及两授权材料节点文件摘要。不代表 32 家均已完成外部现场扫描，也不代表所有扫描产品均已验证。
