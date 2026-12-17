"""Read public trust formats locally without invoking applications or services."""

import base64
import hashlib
import re
import struct


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def der_values(data):
    values = []
    pos = 0
    while pos < len(data):
        start = pos
        require(pos + 2 <= len(data), "truncated DER header")
        tag, length = data[pos:pos + 2]
        pos += 2
        if length & 128:
            size = length & 127
            require(0 < size <= 4 and pos + size <= len(data), "invalid DER length")
            length = int.from_bytes(data[pos:pos + size], "big")
            require(length >= 128 and data[pos] != 0, "noncanonical DER length")
            pos += size
        stop = pos + length
        require(stop <= len(data), "truncated DER body")
        values.append((tag, data[pos:stop], data[start:stop]))
        pos = stop
    return values


def inner(data, tag):
    parts = der_values(data)
    require(len(parts) == 1 and parts[0][0] == tag, "unexpected DER wrapper")
    return parts[0][1]


def certificate_info(der):
    certificate = der_values(inner(der, 0x30))
    require([x[0] for x in certificate] == [0x30, 0x30, 3], "invalid X.509 certificate")
    frame = der_values(certificate[0][1])
    if frame[0][0] == 160:
        frame = frame[1:]
    require([x[0] for x in frame[:6]] == [2, 0x30, 0x30, 0x30, 0x30, 0x30], "invalid certificate material")
    spki = der_values(frame[5][1])
    require([x[0] for x in spki] == [0x30, 3] and spki[1][1][0] == 0, "invalid SPKI section")
    algorithm = der_values(spki[0][1])
    oid = algorithm[0][1].hex()
    if oid == "2a864886f70d010101":
        numbers = der_values(inner(spki[1][1][1:], 0x30))
        require(len(numbers) == 2 and numbers[0][0] == 2, "invalid RSA public key")
        name, bits = "RSA", int.from_bytes(numbers[0][1], "big").bit_length()
        require(bits >= 3072, "unexpected RSA length")
    elif oid == "2a8648ce3d0201":
        name = "EC"
        bits = {"2a8648ce3d030107": 256, "2b81040022": 384}[algorithm[1][1].hex()]
        require(len(spki[1][1]) == 2 + 2 * (bits // 8) and spki[1][1][1] == 4, "invalid EC public key")
    elif oid == "2b6570":
        name, bits = "Ed25519", 256
        require(len(spki[1][1]) == 33, "invalid Ed25519 public key")
    else:
        raise ValueError("unapproved public key algorithm")
    return {
        "sha256": sha(der), "spki": sha(frame[5][2]), "algorithm": name, "bits": bits,
        "issuer": sha(frame[2][2]), "subject": sha(frame[4][2]), "serial": frame[0][1].hex(),
    }


PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----\r?\n?")


def pem_certificates(data):
    certificates = []
    while data:
        match = PEM_CERT.match(data)
        require(match is not None, "non-certificate block in public PEM")
        der = base64.b64decode(b"".join(match[1].split()), validate=True)
        certificate_info(der)
        certificates.append(der)
        data = data[match.end():]
    require(certificates, "certificate bundle is empty")
    return certificates


def pkcs12_public_certificates(data):
    content_oid = bytes.fromhex("2a864886f70d010701")
    cert_bag = bytes.fromhex("2a864886f70d010c0a0103")
    x509_certificate = bytes.fromhex("2a864886f70d01091601")

    def clear_content(raw):
        fields = der_values(raw)
        require(len(fields) == 2 and fields[0][:2] == (6, content_oid) and fields[1][0] == 160,
                "non-public or unsupported PFX content")
        return inner(fields[1][1], 4)

    pfx = der_values(inner(data, 0x30))
    require(len(pfx) == 2 and pfx[0][:2] == (2, b"\x03") and pfx[1][0] == 0x30,
            "unexpected public PFX structure")
    authenticated = der_values(inner(clear_content(pfx[1][1]), 0x30))
    certificates = []
    for content in authenticated:
        require(content[0] == 0x30, "invalid PFX content info")
        for bag in der_values(inner(clear_content(content[1]), 0x30)):
            require(bag[0] == 0x30, "invalid PFX safe bag")
            fields = der_values(bag[1])
            require(len(fields) in (2, 3) and fields[0][:2] == (6, cert_bag) and fields[1][0] == 160,
                    "PFX contains a non-certificate bag")
            cert = der_values(inner(fields[1][1], 0x30))
            require(len(cert) == 2 and cert[0][:2] == (6, x509_certificate) and cert[1][0] == 160,
                    "unexpected PFX certificate type")
            value = inner(cert[1][1], 4)
            certificate_info(value)
            certificates.append(value)
    require(certificates, "public PFX is empty")
    return certificates


def ssh_info(data, *, hostname=None):
    parts = data.decode("ascii").strip().split()
    if hostname is not None:
        require(parts.pop(0) == hostname, "unexpected SSH pin scope")
    require(len(parts) == 2, "invalid SSH public record")
    name, encoded = parts
    wire = base64.b64decode(encoded, validate=True)
    rest = wire
    fields = []
    while rest:
        require(len(rest) >= 4, "invalid SSH public key field")
        length = struct.unpack_from(">I", rest)[0]
        require(0 < length <= len(rest) - 4, "truncated SSH public key")
        fields.append(rest[4:4 + length])
        rest = rest[4 + length:]
    require(fields and fields[0] == name.encode(), "SSH algorithm and material disagree")
    if name == "ssh-ed25519":
        require(len(fields) == 2 and len(fields[1]) == 32, "invalid Ed25519 SSH record")
    elif name == "ecdsa-sha2-nistp256":
        require(len(fields) == 3 and fields[1] == b"nistp256" and len(fields[2]) == 65 and fields[2][0] == 4,
                "invalid ECDSA SSH point")
    else:
        raise ValueError("unapproved SSH algorithm")
    return {"algorithm": name, "wire_sha256": sha(wire)}
