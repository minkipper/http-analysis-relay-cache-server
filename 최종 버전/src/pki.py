#!/usr/bin/env python3
"""
Role ① PKI: private Root CA and per-domain certificates for HTTPS MITM caching.

Uses the `openssl` command, because Python's standard library cannot create certificates.
Files live in certs/ (git-ignored, never commit them):
  certs/ca.crt, certs/ca.key   team Root CA (register ca.crt as trusted; never share ca.key)
  certs/leaf.key               one private key shared by all site certificates (faster than one per site)
  certs/hosts/<host>.crt       per-domain certificates, issued on first use and reused

Used by Role ② (TLS session):
  cert_path, key_path = get_cert_for("ko.wikipedia.org")
  context.load_cert_chain(cert_path, key_path)

Run:  python3 pki.py                 create the Root CA (once) and print where it is
      python3 pki.py example.com     issue (or reuse) the certificate for one domain
"""
import ipaddress
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading

CERT_DIR = pathlib.Path(__file__).resolve().parent / "certs"
CA_CERT = CERT_DIR / "ca.crt"
CA_KEY = CERT_DIR / "ca.key"
LEAF_KEY = CERT_DIR / "leaf.key"
HOST_DIR = CERT_DIR / "hosts"

CA_NAME = "HTTP Relay Cache Server Dev CA"
CA_DAYS = 3650
LEAF_DAYS = 397  # browsers reject server certificates valid for longer than 398 days

# One label: letters/digits/hyphens, not starting or ending with a hyphen
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_lock = threading.RLock()  # several proxy threads may ask for the same new domain at once
_issued = {}

_REQ_CONFIG = """[req]
distinguished_name = dn
[dn]
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid
subjectAltName = {san}
"""


def _openssl(*args):
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl not found: macOS/WSL include it, on Windows it comes with Git for Windows")
    result = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed: {result.stderr.strip()}")


def _restrict_key_permissions(path):
    """Restrict private key file permissions to the current user (POSIX chmod + Windows NTFS ACL)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if (domain and user) else user
        if principal:
            try:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(R,W)"],
                    capture_output=True,
                )
            except OSError:
                pass


def _new_private_key(path):
    _openssl("genrsa", "-out", str(path), "2048")
    _restrict_key_permissions(path)


def _config_file(tmp, san="DNS:unused"):
    path = pathlib.Path(tmp, "openssl.cnf")
    path.write_text(_REQ_CONFIG.format(san=san))
    return str(path)


def ensure_ca():
    """Create the team Root CA once; later calls just return its certificate path."""
    with _lock:
        if CA_CERT.exists() and CA_KEY.exists():
            return str(CA_CERT)
        HOST_DIR.mkdir(parents=True, exist_ok=True)
        for old in HOST_DIR.glob("*.crt"):  # certificates signed by a previous CA would no longer verify
            old.unlink()
        _issued.clear()
        _new_private_key(CA_KEY)
        with tempfile.TemporaryDirectory() as tmp:
            _openssl("req", "-x509", "-new", "-sha256", "-key", str(CA_KEY), "-days", str(CA_DAYS),
                     "-subj", f"/CN={CA_NAME}", "-config", _config_file(tmp), "-extensions", "v3_ca",
                     "-out", str(CA_CERT))
        return str(CA_CERT)


def normalize_host(host):
    """Lower-case and validate a host name or IP; it comes from the client's request, so reject anything odd."""
    host = host.strip().lower().rstrip(".").strip("[]")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not _HOSTNAME.match(host):
        raise ValueError(f"invalid host name: {host!r}")
    return host


def _safe_cert_filename(host):
    """Sanitize IPv6 colons so host certificate filenames are valid on Windows and POSIX."""
    return host.replace(":", "_")


def get_cert_for(host):
    """Return (cert_path, key_path) for this domain, issuing a certificate signed by our CA on first use."""
    host = normalize_host(host)
    with _lock:
        if host in _issued:
            return _issued[host]
        ensure_ca()
        cert = HOST_DIR / f"{_safe_cert_filename(host)}.crt"
        # shortcut: a cert on disk is reused without checking expiry (397 days), re-run after deleting certs/hosts if needed
        if not cert.exists():
            _issue(host, cert)
        _issued[host] = (str(cert), str(LEAF_KEY))
        return _issued[host]


def _issue(host, cert):
    if not LEAF_KEY.exists():
        _new_private_key(LEAF_KEY)
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    san = f"IP:{host}" if is_ip else f"DNS:{host}"  # browsers only trust the name in subjectAltName, not the CN
    with tempfile.TemporaryDirectory() as tmp:
        config = _config_file(tmp, san)
        csr = str(pathlib.Path(tmp, "host.csr"))
        _openssl("req", "-new", "-key", str(LEAF_KEY), "-subj", f"/CN={host[:64]}", "-config", config, "-out", csr)
        _openssl("x509", "-req", "-sha256", "-in", csr, "-CA", str(CA_CERT), "-CAkey", str(CA_KEY),
                 "-set_serial", f"0x{secrets.token_hex(16)}", "-days", str(LEAF_DAYS),
                 "-extfile", config, "-extensions", "v3_leaf", "-out", str(cert))


def main():
    ca = ensure_ca()
    print(f"Root CA certificate: {ca}")
    print("Register this file as a trusted root on the test machine (see docs/CA_GUIDE.md).")
    for host in sys.argv[1:]:
        cert, key = get_cert_for(host)
        print(f"{host}: cert={cert} key={key}")


if __name__ == "__main__":
    main()
