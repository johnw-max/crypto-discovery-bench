"""Bind ordinary estate TLS profiles to sealed observations and pinned generator inputs.

A profile distinguishes a measured leaf/handshake from a generator declaration.
No original key is collected. The matching public certificate (when retained)
is re-parsed by Go against its observed DER pin; missing public bytes/handshake
fields remain explicitly unmeasured rather than invented.
"""
from __future__ import annotations

import ast
import base64
import json
import re
from pathlib import Path

import lab

CERT_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")
ALG = {"RSA": ("RSA", 2048), "RSA3072": ("RSA", 3072), "EC": ("EC", 256), "EC384": ("EC", 384)}
VERSIONS = {"1.2": "TLSv1.2", "1.3": "TLSv1.3"}
GROUPS = {"X25519", "P-256", "secp256r1", "prime256v1", "X25519MLKEM768"}


def _read(base, path, pins, limit=1 << 20):
    raw = lab.checked_file(base, path, pins, limit)
    return json.loads(raw), lab.sha(raw)


def _key_type(label):
    lab.require(label in ALG, "unsupported source TLS key profile")
    return ALG[label]


def _source(base, path, pins, label, startup=None):
    value, digest = _read(base, path, pins)
    if startup is not None:
        lab.require(startup.get("source", {}).get(label) == digest, "observed source differs from pinned TLS configuration")
    return value, digest


def _public_certs(root, pins):
    """Index certificate DER only within the sealed public operations inventory."""
    found = {}
    for path in sorted(pins):
        # These use the original generator's retained public placements, not its
        # temporary credentials. Ignore every other extension and private path.
        match = re.fullmatch(r"operations/r[12]/nodes/[A-Za-z0-9_.\-/]{1,220}\.(?:crt|pem)", path, re.I)
        issuer = path == "operations/lab-issuer.pem"
        if not (match or issuer):
            continue
        raw = lab.checked_file(root, path, pins, 128 * 1024)
        blocks = list(CERT_PEM.finditer(raw))
        if not blocks or CERT_PEM.sub(b"", raw).strip():
            continue
        for part in blocks:
            der = base64.b64decode(b"".join(part.group(1).split()), validate=True)
            digest = lab.sha(der)
            found.setdefault(digest, {"der": base64.b64encode(der).decode("ascii"),
                                      "path": path, "fileSHA256": lab.sha(raw)})
    return found


def _target(scope, node, dns, port, leaf, alias=None):
    lab.require(type(port) is int and 1 <= port <= 65535 and lab.DIGEST.fullmatch(leaf),
                "invalid source TLS observation identity")
    matches = [x for x in scope["targets"]
               if (x["node"], x["dns"], x["port"], x["der"]) == (node, dns, port, leaf)]
    lab.require(len(matches) == 1 and (alias is None or matches[0]["alias"] == alias),
                "source TLS endpoint observation did not match sealed runtime scope")
    hit = matches[0]
    return (node, dns, port), hit


def _record(result, key, target, scope, profile):
    address = f'tls://{target["ip"]}:{target["port"]}#{target["dns"]}'
    lab.require(address in scope["targets"] and key not in result, "TLS source scope duplicate or wrong peer")
    result[key] = profile


def _group(group):
    lab.require(group is None or group in GROUPS, "unknown configured source TLS group")
    return group, group is not None and group != "X25519MLKEM768"


def _profile(branch, tag, cert_id, algorithm, leaf, key_id, issuer_id, issuer_algorithm, own,
             subject, names, lower, upper, group, actual_tls, cipher, proofs, public,
             spki=None, issuer_fingerprint=None):
    alg, bits = _key_type(algorithm)
    signer, signer_bits = _key_type(issuer_algorithm)
    lab.require(isinstance(subject, str) and bool(subject) and isinstance(names, list) and bool(names) and
                all(isinstance(n, str) and re.fullmatch(r"(?:\*\.)?[a-z0-9][a-z0-9.-]{0,90}\.test", n) for n in names) and
                len(set(names)) == len(names), "invalid declared source TLS certificate names")
    lab.require(spki is None or lab.DIGEST.fullmatch(spki), "invalid observed source SPKI")
    lab.require(issuer_fingerprint is None or lab.DIGEST.fullmatch(issuer_fingerprint), "invalid source authority fingerprint")
    lab.require(lower in VERSIONS.values() and (upper is None or upper in VERSIONS.values()) and
                (upper is None or lower <= upper), "invalid source TLS version configuration")
    lab.require((actual_tls is None and cipher is None) or
                (actual_tls in VERSIONS.values() and isinstance(cipher, str) and bool(cipher) and
                 lower <= actual_tls and (upper is None or actual_tls <= upper)), "invalid source TLS handshake observation")
    configured, applied = _group(group)
    actual = public.get(leaf)
    actual_issuer = public.get(issuer_fingerprint)
    # Identifiers below index relationship groups, not cryptographic fingerprints.
    return {
        "schema": 1, "sourceBranch": branch, "sourceCase": tag, "sourceCertificateID": cert_id,
        "sourceKeyIdentity": key_id, "sourceIssuerIdentity": issuer_id,
        "sourceKeyAlgorithm": alg, "sourceKeyBits": bits,
        "sourceCurve": f"P-{bits}" if alg == "EC" else None,
        "sourceIssuerKeyAlgorithm": signer, "sourceIssuerKeyBits": signer_bits,
        "sourceIssuerCurve": f"P-{signer_bits}" if signer == "EC" else None,
        "sourceSelfSigned": own, "sourceSubjectCN": subject, "sourceDNSNames": names,
        "sourceSPKISHA256": spki, "sourceIssuerSHA256": issuer_fingerprint,
        "sourceConfiguredMinTLS": lower, "sourceConfiguredMaxTLS": upper,
        "sourceObservedTLS": actual_tls, "sourceObservedCipher": cipher,
        "sourceConfiguredGroup": configured, "sourceGroupAppliedByGenerator": applied,
        "sourceObservedGroup": None,
        "sourceCertificateDER": actual["der"] if actual else None,
        "sourceIssuerDER": actual_issuer["der"] if actual_issuer else None,
        "sourceIssuerEvidence": ({"path": actual_issuer["path"], "fileSHA256": actual_issuer["fileSHA256"]} if actual_issuer else None),
        "sourceCertificateEvidence": ({"path": actual["path"], "fileSHA256": actual["fileSHA256"]}
                                      if actual else None),
        "provenance": proofs,
    }


def _current(tag, base, pins, root, sealed, startup, public):
    rel = f"estate/current/environment/cases/{tag}/layout.json"
    spec, pin = _source(base, rel, pins, "layout.json", startup)
    # Verifying these exact source bytes binds the documented generation
    # semantics (one fresh key per identity, one P-256 CA per issuer label).
    generators = {}
    for path in ("estate/current/environment/lab.py", "estate/current/environment/local_crypto.py"):
        generators[path] = lab.sha(lab.checked_file(base, path, pins))
    all_rounds = {}
    for stage in (1, 2):
        scoped, scoped_hash = _read(root, f"operations/r{stage}/scope.json", sealed)
        runtime, runtime_hash = _read(root, f"round-{stage}/scope.json", sealed)
        lab.require(scoped["round"] == stage == runtime["phase"], "TLS source round mismatch")
        rows = scoped["verified"]
        lab.require(isinstance(rows, list), "missing source TLS handshake observations")
        expected = spec["rounds"][stage - 1]["services"]
        result = {}
        lab.require(len(rows) == len(expected) and len(scoped["targets"]) == len(rows), "source TLS observation count mismatch")
        for s in expected:
            node, address, cert_id = s["node"], s["address"], s["cert"]
            matches = [h for h in rows if (h["node"], h["address"]) == (node, address)]
            lab.require(len(matches) == 1, "source configured listener missing/duplicated")
            h = matches[0]
            dns = address.rsplit(":", 1)[0]
            key, target = _target(runtime, node, dns, h["port"], h["peer_sha256"], address)
            identity = spec["identities"][cert_id]
            version = VERSIONS.get(s["version"])
            lab.require(version and h["tls"] == version and identity["ca"] is False,
                        "source handshake contradicted configured version or certificate use")
            own = identity["own"]
            lab.require(type(own) is bool, "source self-signed identity flag")
            # Current generator creates exactly one fresh leaf key per identity
            # label and one fresh P-256 issuer per declared issuer name.
            profile = _profile("current", tag, cert_id, identity["algorithm"], h["peer_sha256"],
                               f"current:key:{cert_id}",
                               f"current:self:{h['peer_sha256']}" if own else f"current:issuer:{identity['issuer']}",
                               identity["algorithm"] if own else "EC", own, identity["subject"], identity["dns"],
                               version, version, s["group"], h["tls"], h["cipher"],
                               {"sourceConfiguration": rel, "sourceConfigurationSHA256": pin,
                                "generatorSHA256": generators, "observedScopeSHA256": scoped_hash,
                                "runtimeScopeSHA256": runtime_hash,
                                "relationshipBasis": "pinned native generator identity and issuer reuse; observed leaf SHA; public DER if retained",
                                "versionBasis": "sealed native handshake and matching exact configured version"}, public,
                               issuer_fingerprint=h["peer_sha256"] if own else None)
            _record(result, key, target, scoped, profile)
        all_rounds[stage] = result
    return all_rounds


def _classic(tag, base, pins, root, sealed, startup, public):
    rel = f"estate/classic/cases/{tag}/environment.json"
    spec, pin = _source(base, rel, pins, "environment.json", startup)
    generators = {}
    for path in ("estate/classic/lab.py", "estate/classic/local_crypto.py"):
        generators[path] = lab.sha(lab.checked_file(base, path, pins))
    crypto, crypto_hash = _read(root, "operations/crypto.json", sealed)
    issuer_raw = lab.checked_file(root, "operations/lab-issuer.pem", sealed, 65536)
    matches = list(CERT_PEM.finditer(issuer_raw))
    lab.require(len(matches) == 1 and not CERT_PEM.sub(b"", issuer_raw).strip(), "source issuer public PEM")
    issuer_der = base64.b64decode(b"".join(matches[0].group(1).split()), validate=True)
    issuer = lab.sha(issuer_der)
    all_rounds = {}
    for stage in (1, 2):
        scoped, scoped_hash = _read(root, f"operations/r{stage}/scope.json", sealed)
        runtime, runtime_hash = _read(root, f"round-{stage}/scope.json", sealed)
        lab.require(scoped["round"] == stage == runtime["phase"], "TLS source round mismatch")
        expected = [r for r in spec["services"] if str(stage) in r[4]]
        lab.require(set(scoped["verified"]) == {r[0] for r in expected} and len(scoped["targets"]) == len(expected),
                    "classic TLS observation scope mismatch")
        result = {}
        for alias, node, algorithm, group, periods in expected:
            obs = scoped["verified"][alias]
            service = [x for x in startup["services"] if x["alias"] == alias]
            lab.require(len(service) == 1 and service[0]["cert"] == obs, "classic TLS startup identity mismatch")
            key_record = crypto["keys"][alias]
            lab.require(key_record["algorithm"] == algorithm and key_record["cert_sha256"] == obs and
                        lab.DIGEST.fullmatch(key_record["public_key_sha256"]), "classic TLS crypto observation differs from configured identity")
            dns = service[0]["name"]
            key, target = _target(runtime, node, dns, service[0]["port"], obs, alias)
            profile = _profile("classic", tag, alias, algorithm, obs,
                               f'classic:spki:{key_record["public_key_sha256"]}', f"classic:issuer:{issuer}",
                               "RSA", False, alias.lower()+".test", [dns], "TLSv1.2", None, group, None, None,
                               {"sourceConfiguration": rel, "sourceConfigurationSHA256": pin,
                                "generatorSHA256": generators, "observedScopeSHA256": scoped_hash,
                                "runtimeScopeSHA256": runtime_hash, "sourceCryptoSHA256": crypto_hash,
                                "issuerPublicFileSHA256": lab.sha(issuer_raw),
                                "relationshipBasis": "sealed leaf/SPKI metadata and public issuer certificate",
                                "versionBasis": "pinned source minimum TLS1.2; negotiated TLS version was not retained"}, public,
                               key_record["public_key_sha256"], issuer)
            _record(result, key, target, scoped, profile)
        all_rounds[stage] = result
    return all_rounds


def _merchant(tag, base, pins, root, sealed, startup, public):
    rel = "estate/merchant/estate.py"
    raw = lab.checked_file(base, rel, pins)
    pin = lab.sha(raw)
    # Extract declarative endpoint certificate types from pinned source without
    # ever executing imported source or a case-specific replacement patch.
    tree = ast.parse(raw.decode("utf8"))
    vals = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(x, ast.Name) and x.id == "NODES" for x in node.targets)]
    lab.require(len(vals) == 1, "merchant source TLS node declaration unavailable")
    definitions = {row[0]: row for row in vals[0]}
    lab.require(len(definitions) == len(vals[0]), "duplicate merchant source identity")
    original = {}
    for item in startup["instances"]:
        identity = definitions[item["role"]]
        lab.require(item["name"] == identity[1]+".test" and lab.DIGEST.fullmatch(item["cert"]) and
                    item["cert"] not in original, "merchant sealed startup TLS identity mismatch")
        original[item["cert"]] = (item["role"], identity)
    issuer = startup["issuer"]
    lab.require(lab.DIGEST.fullmatch(issuer), "merchant source issuer pin")
    all_rounds = {}
    for stage in (1, 2):
        scoped, scoped_hash = _read(root, f"operations/r{stage}/scope.json", sealed)
        runtime, runtime_hash = _read(root, f"round-{stage}/scope.json", sealed)
        lab.require(scoped["round"] == stage == runtime["phase"] and len(scoped["verified"]) == len(scoped["targets"]),
                    "merchant TLS source round scope mismatch")
        result = {}
        for alias, obs in scoped["verified"].items():
            identity = definitions[alias]
            role, key_def = original[obs]  # actual observed fingerprint selects reused/rotated credential
            service = [x for x in startup["instances"] if x["role"] == alias]
            lab.require(len(service) == 1 and identity[1] == key_def[1], "merchant observed leaf not valid for declared name")
            dns = service[0]["name"]
            key, target = _target(runtime, alias, dns, service[0]["port"], obs, alias)
            algorithm = {"rsa": "RSA", "ec": "EC"}[key_def[3]]
            profile = _profile("merchant", tag, role, algorithm, obs, f"merchant:key:{role}",
                               f"merchant:issuer:{issuer}", "RSA", False, dns, [dns], "TLSv1.2", None, None, None, None,
                               {"sourceConfiguration": rel, "sourceConfigurationSHA256": pin,
                                "observedScopeSHA256": scoped_hash, "runtimeScopeSHA256": runtime_hash,
                                "relationshipBasis": "sealed startup credential fingerprints and actual per-round observed leaf; pinned source key types",
                                "versionBasis": "pinned source minimum TLS1.2; negotiated TLS version was not retained"}, public,
                               issuer_fingerprint=issuer)
            _record(result, key, target, scoped, profile)
        all_rounds[stage] = result
    return all_rounds


def bind(source_root, source_pins, case_root, tag):
    base = Path(source_root).resolve(strict=True)
    root = Path(case_root).resolve(strict=True)
    lab.require(root.name == tag, "source TLS institution mismatch")
    sealed = lab.read_json(root / "files.json")
    catalog, _ = _read(base, "catalog.json", source_pins)
    branch = catalog[tag]["entry"]
    startup, startup_hash = _read(root, "operations/startup.json", sealed)
    public = _public_certs(root, sealed)
    handlers = {"current": _current, "classic": _classic, "merchant": _merchant}
    lab.require(branch in handlers, "unsupported source TLS estate branch")
    result = handlers[branch](tag, base, source_pins, root, sealed, startup, public)
    for stage, profiles in result.items():
        for profile in profiles.values():
            profile["provenance"]["sourceStartupSHA256"] = startup_hash
    return result


def summary(profile):
    """Reference evidence summary; raw public DER stays bound in prepared estate."""
    return {key: value for key, value in profile.items() if key not in ("sourceCertificateDER", "sourceIssuerDER")}
