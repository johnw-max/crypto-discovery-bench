# Sample Bank | Reference environment

## Banking business and system overview

Sample Bank is a runnable simulated banking environment for exploring how a bank discovers and inventories cryptographic assets distributed across business systems in preparation for post-quantum cryptography (PQC) migration.

The bank serves customers through internet banking, mobile banking and branch kiosks. The payments gateway, core banking and card switch handle transaction processing and accounting. A central key management platform supports internal certificate issuance and key usage, while staff single sign-on, the data warehouse and offsite disaster recovery support day-to-day office operations, data processing and business continuity.

The bank environment includes ten business and supporting systems, simulating a mix of internally developed and third-party software. Technical materials include:

- **Source code:** TypeScript for internet banking, Go for mobile banking, and Python for staff single sign-on and the data warehouse.
- **Application packages and binaries:** a Go executable for the payments gateway, a Java application package for core banking, and a C binary for the card switch.
- **Runtime configurations and cryptographic materials:** TLS 1.2/1.3, SSH, digital certificates, hardware security module (HSM) key inventories, system inventories and hostname resolution records.

The architecture diagram below shows the business groups and key technical associations, including the shared certificate used by the two online channels, centrally managed keys used by multiple systems, and a static configuration reference from internet banking to core banking.

![Sb Arch](guide-sb-arch.svg)

## Two-round collection exercise

Sample Bank defines two rounds of collection. The first records the initial environment; the second simulates the state after routine bank operations and maintenance. Between the rounds, the staff login SSH key is upgraded, the data warehouse host is shut down, a branch kiosk receives an additional certificate, and the payments gateway's certificate file is removed from disk. Comparing the observations before and after these changes illustrates remediation effects, changes in the collection scope, and differences between on-disk and online service states.

## Ten business systems

### Customer service channels

Internet banking and mobile banking are the bank's online customer entry points. Their domain names resolve to the same front-end load balancer, which is configured with the shared wildcard certificate. The first internet banking application host and the mobile API host also hold copies of that certificate. Verify the TLS certificate presented by each application server and its configuration separately. The diagram below illustrates this shared relationship and how the cryptographic configuration on each host creates distinct inventory items.

![Sb Channels Certs](guide-sb-channels-certs.svg)

#### Internet Banking

The simulated bank's internally developed web channel lets customers view their accounts and carry out transactions. The system consists of two application hosts and a front-end load balancer. The TypeScript source code resides on the first application host.

Both application hosts use TLS 1.3, but their key exchange configurations differ: the first is configured only for classical X25519, while the second is configured for both the hybrid group X25519MLKEM768, which incorporates ML-KEM, and classical X25519. The group used on a particular connection depends on negotiation between the peers. This configuration difference makes it insufficient to sample just one server when determining whether the entire system is post-quantum capable.

The first application host also stores an inactive upstream configuration file that references Core Banking; it is not loaded into the running service. It is a clue for investigating a potential dependency, not evidence confirming that the two systems communicate online.

The internet banking application also issues JWTs to authenticated users. The following issuance logic from the local TypeScript source code uses three digital signature algorithms: RS256, PS256 and ES256.

```ts
// Source: excerpt from internet banking local source code server.ts (private key definitions omitted)
const rsaToken = await new SignJWT({ role: "user" })
  .setProtectedHeader({ alg: "RS256", typ: "JWT" })
  .setSubject(input.username).setIssuedAt().setExpirationTime("1h")
  .sign(rsaKeys.privateKey);
const rsaPssToken = await new SignJWT({ role: "user" })
  .setProtectedHeader({ alg: "PS256", typ: "JWT" })
  .setSubject(input.username).setIssuedAt().setExpirationTime("1h")
  .sign(rsaKeys.privateKey);
const ecToken = await new SignJWT({ role: "user" })
  .setProtectedHeader({ alg: "ES256", typ: "JWT" })
  .setSubject(input.username).setIssuedAt().setExpirationTime("1h")
  .sign(ecKeys.privateKey);
```

These algorithms are independent of TLS. Even if the network endpoint is upgraded to support post-quantum key exchange, the application's own token issuance and signature verification still need to be included separately in the cryptographic migration.

#### Mobile API

The bank's internally developed external-facing API supports account queries, transactions and other functions in the mobile app. Its Go source code resides on the application host, which currently runs TLS 1.2.

Mobile banking shares the front-end load balancer's wildcard certificate material with internet banking, a relationship that can be corroborated by hostname resolution records and certificate fingerprints. After updating the shared certificate, validate both channels separately. The migration approach for mobile banking has not yet been decided. The bank should assess TLS compatibility across supported versions of the mobile app and the back end before planning the upgrade.

#### Branch Kiosks

These are third-party internal self-service devices that customers use at physical bank branches. Four kiosk hosts appear in the inventory, but only one lies within the actual collection scope and currently uses TLS 1.2.

In the second round, that kiosk receives an additional EC P-256 certificate and key. The other three kiosks outside the collection scope still require verification; the remediation status of one device cannot establish the state of the whole branch kiosk system.

### Payment processing and core accounting

This group consists of three third-party software systems. The bank cannot directly inspect their complete source code, but their operating configurations, program files and HSM key inventory provide evidence of cryptographic use and business associations.

#### Payments Gateway

The payments gateway handles card payments and receives and forwards payment transactions. Its application host runs a compiled Go program (including a stripped build) and associated configurations. Its online interface uses TLS 1.2.

Although the software is third-party, the signing key is held in the bank's own HSM. The RSA 2048 signing key in the HSM inventory can be traced to the payments gateway through the hostname and IP address mapping.

The environment materials also show two notable conditions: another gateway host missing from the system inventory uses the same certificate material; in the second round, the certificate file on the registered gateway is removed from disk, while its TLS service continues running. This demonstrates why inventories, files on disk and online endpoints need to be corroborated to avoid missing certificates still in use.

#### Core Banking

Core banking handles interbank transfers, customer records and accounting. This large third-party suite consists of an application server and a database server, with a Java application package on the application side. Both servers use TLS 1.2.

In addition to the two TLS service endpoints, core banking uses a centrally held RSA 2048 message signing key in the HSM. Core banking must retain customer records for many years, so assess confidentiality requirements for data in transit and at rest. Message signing serves a separate purpose—integrity and authenticity—and the corresponding RSA 2048 key and verification workflow should be assessed independently. Since the software depends on an external vendor, migration planning needs to establish the product's post-quantum support roadmap and upgrade arrangements in advance.

#### Card Switch

This critical internal system handles bank card transaction routing and message processing. It runs a C binary and key-management tools without source code, and its online service uses TLS 1.2. The case also includes a realistic constraint: the original software vendor is no longer reachable.

The HSM records show two 112-bit 3DES keys used by this system, one for encryption and the other for message authentication. 3DES is a legacy algorithm requiring remediation today, not merely a prospective quantum risk. The absence of source code and original vendor support makes it particularly important to assess upgrades, replacement and compensating protection measures.

### Shared key management and internal certificate authority

#### Key management (HSM)

This third-party platform centrally holds the bank’s business keys and supports signing, encryption and decryption, and internal certificate issuance. An HSM is hardware designed specifically to protect keys and perform cryptographic operations. The internal certificate authority (CA) issues certificates used by the bank's internal servers.

The HSM inventory for this case records key algorithms, lengths, purposes and callers. Combined with the system inventory and name resolution records, it connects the keys used by the payments gateway, core banking, card switch and data warehouse to their respective systems. It also identifies two unregistered callers. The diagram below illustrates these specific associations.

![Sb Hsm Map](guide-sb-hsm-map.svg)

The following actual entries from the inventory show key identifiers, properties and caller associations only; they contain no key values.

| Key identifier | Algorithm and length | Purpose | Associated system |
| --- | --- | --- | --- |
| slot-4 | RSA 2048 | Signature | Payments Gateway |
| core-msg-sign | RSA 2048 | Signature | Core Banking |
| zone-2-pin | 3DES 112 | Encryption | Card Switch |
| zone-2-mac | 3DES 112 | Message authentication | Card Switch |
| dw-backup | AES 256 | Encryption | Data Warehouse backups |
| slot-9 | RSA 2048 | Signature | Two unregistered callers |
| root-ca | RSA 3072 | Certificate signing | Internal CA |
| km-admin-tls | RSA 2048 | TLS service | Key management endpoint |

The platform also has a legacy CA hostname alias that still directs servers not yet re-enrolled to the current platform. Migration requires confirming target algorithm support and upgrade arrangements with the HSM vendor, coordinating the transition with existing calling systems, and establishing ownership of unregistered callers and the systems served by the legacy CA. Re-enrolment and validation should precede an assessment of whether the alias can be retired.

### Internal office systems, data analytics and disaster recovery

#### Staff SSO

Employees use a unified sign-on portal to access internal bank applications. The system's Python code resides on the host, which provides both a web login and an SSH administration endpoint.

The system inventory registers the same system twice: the first entry includes the complete host, ports and source code path, while the other includes only the hostname and IP address. These duplicate entries need to be consolidated during inventory work, rather than treated as two systems when assigning tasks.

In the first round, SSH uses a 1024-bit RSA host key. The second round replaces it with a 3072-bit RSA key. This is remediation of a weak key today and should remain distinct from future PQC migration.

#### Data Warehouse

The bank's internally developed data analytics system aggregates customer and business data for reporting and batch processing. No owner has been assigned to the Data Warehouse. Its Python data processing code resides directly on its host.

The data warehouse backup key in the HSM records uses AES-256. 256-bit symmetric encryption provides a relatively high security margin against quantum attacks, but requires assessment in the context of key management practices and its specific usage.

Its local Python source code, meanwhile, uses RS256 to issue tokens and verify their signatures:

```python
# Source: excerpt from Data Warehouse local source code token_service.py (ALGORITHM is RS256)
def issue(payload: dict, private_key) -> str:
    return jwt.encode(payload, private_key, algorithm=ALGORITHM)


def verify(token: str, public_pem: bytes) -> dict:
    public_key = serialization.load_pem_public_key(public_pem)
    return jwt.decode(token, public_key, algorithms=[ALGORITHM])
```

The Data Warehouse also provides a TLS certificate for its database connection. When the host shuts down in round two, its online ports and locally stored source code cannot be collected again. Retain the earlier certificate and endpoint records and verify their status when the host returns. This situation illustrates that ongoing inventory work needs to retain previous discoveries, establish an owner and arrange a follow-up assessment after the host is restored.

#### Treasury (offsite DR)

This system represents an offsite disaster recovery scenario for the bank's treasury function. The current inventory registers only the system name, without information about hosts, service endpoints, code or ownership.

Automated collection cannot provide complete evidence for a disaster recovery system like this. Before migrating the primary site, document the offsite disaster recovery assets and owners, and include certificate and protocol compatibility in recovery failover validation.

### Changes between the two rounds

The following diagram shows four planned environment changes in the Sample Bank scenario, illustrating inventory challenges related to weak-key remediation, host shutdown, certificate additions and differences between online service and on-disk states.

![Sb Round Changes](guide-sb-round-changes.svg)

## How to explore Sample Bank

Choose either a quick review of the preloaded sample or, if the standalone deployment package has been obtained, real-time collection in a locally deployed environment.

![Sb Experience Paths](guide-sb-experience-paths.svg)

### In-product experience

Use Qubit Zero's `Load Sample Bank` feature to view preloaded assets and business scenarios for the ten systems and quickly become familiar with the reference bank's cryptographic materials. This directly loads pre-existing sample data and does not rerun a scan.

### Standalone deployment and real-time collection

After obtaining the standalone Sample Bank deployment package, follow its README to start the 14 container hosts and collect data locally in a Docker environment. The public benchmark repository currently provides this reference documentation, not the complete standalone deployment package. The deployment package includes the following basic commands:

```bash
./build.sh
docker build -t qz-bank-host . && docker compose up -d
./scan.sh
docker compose down
```

If the environment needs to be regenerated, stop the existing containers first. Use Qubit Zero’s `Reset demo` only in a dedicated demo environment: it clears that environment’s business data (retaining accounts) and restores the initial round to its pre-scan state before live collection. Do not use this feature in an environment containing real business data.

Focus first on four representative situations: the shared certificate and different host configurations, connections between third-party software systems and the bank's HSM, remediation of legacy weak algorithms, and changes in actual asset states across the two rounds.

[Overview](../../README.md) · [简体中文](SampleBank.ZH-CN.md)
