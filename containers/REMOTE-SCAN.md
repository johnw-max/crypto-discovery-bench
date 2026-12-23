# Remote scanning profiles / 远程扫描配置

The existing Linux runner remains the default. Native observations, preparation, and signed business verification are unchanged. The optional access layer exposes only the current scope of this disposable synthetic institution inside the dedicated internal Docker bridge. It is not an agent or a product-specific integration. An external scanner must perform its own collection and preserve its raw results.

现有 Linux runner 默认流程不变。增加的可选访问层只在当前机构、当前轮次的独占内部 Docker 网络内提供扫描目标。它不是某个产品的专属接口，外部扫描工具需要独立采集、保留原始证据。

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

The optional private subnet must not overlap any existing Docker networks or host routing. The runner starts access only after the business round is ready and closes it when advancing. At each READY, scope-round-1.json or scope-round-2.json describes actual current addresses, scoped files and SSH public host-key fingerprints. The operator should verify the external scanner host-key pin. Only a public authorization key is accepted; no private key is copied, no passwords, forwarding, root login, host port publishing or bind mounting are enabled. The root filesystem is read-only; a small executable tmpfs allows standard scanners to upload and remove a helper. The authorized account shares the disposable fixture UID, so scope is an explicit authorization boundary rather than a hardened untrusted-client sandbox. Use only trusted scanners and no state-changing commands; the runner validates the current sealed files again after closing access.

The augmented runner also performs independent TLS handshakes to each exact SNI/IP/port without doing business HTTP requests or sweeping ranges; it measures actual cert fingerprints and TLS metadata, not trust-store validation. The receipt confirms that this benchmark observed these targets, not that a third-party product scanned them. Captured status becomes closed when the checkpoint is released. The immutable scope-round-N.ready.json is a historical snapshot, while scope-round-N.json reports current/closed status. Their SHA-256 digests are linked from the runtime receipt; retain independent external scan evidence from the ready window before sending next/finish.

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
