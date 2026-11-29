"""A secret given to this corpus does not come out of it (2026-11-28).

The only secrets this repository ever handles are the synthetic TEST private keys of `keys/` (not published), read by
build.py alone. No password, PIN, PKCS#12, token or secret environment variable enters any script: `Census` fixes that
with a closed list of every input (options, environment variables, programs run, URLs) and fails on anything new.
`PublishedFiles` proves no private key is in the published files and that every certificate is the synthetic test PKI.
`BuildCanary` runs build.py with fresh keys in a temporary copy and searches every key's secret numbers and encodings in
everything that comes out: stdout, stderr, certificates, PDFs, and the error of a corrupt key file.

Positive controls: each detector finds a real leak of a real key (a PEM key generated here) and the census rejects a
password option, a secret variable, a program with a password in argv and a URL with user info.

    python3 tests/test_secrets.py
"""
import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "keys", "venv", "__pycache__"}
PEM_PRIVATE = b"PRIVATE" + b" KEY-----"          # split so that this file does not match itself
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
except ImportError:  # pragma: no cover
    x509 = None
try:
    import pyhanko  # noqa: F401
except ImportError:
    pyhanko = None


def forms(secret):
    out = {"raw": secret, "hex": secret.hex().encode(), "HEX": secret.hex().upper().encode(),
           "decimal": str(int.from_bytes(secret, "big")).encode()}
    for k in range(3):          # base64 of the secret inside a longer text, at each offset
        whole = base64.b64encode(b"\0" * k + secret + b"\0" * ((3 - (k + len(secret)) % 3) % 3))
        part = whole[(k * 8 + 5) // 6:(k + len(secret)) * 8 // 6]
        out["base64+%d" % k], out["base64url+%d" % k] = part, part.replace(b"+", b"-").replace(b"/", b"_")
    return out


def found(secret, *outputs):
    blob = b"\n".join(o if isinstance(o, bytes) else str(o).encode("utf-8", "surrogatepass") for o in outputs)
    blob += b"\n" + blob.replace(b"\\/", b"/")
    return sorted(n for n, f in forms(secret).items() if f in blob)


def published_files(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(files):
            yield Path(base, n)


def int_bytes(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def key_secrets(key, pem):
    """Every value that would give the key away, in the encodings that could leave a program."""
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    out = {"pkcs8-der": der, "pem": pem, "pem-body": b"".join(pem.splitlines()[1:-1])}
    if isinstance(key, rsa.RSAPrivateKey):
        pn = key.private_numbers()
        out.update(d=int_bytes(pn.d), p=int_bytes(pn.p), q=int_bytes(pn.q))
    else:
        out["ec-d"] = int_bytes(key.private_numbers().private_value)
    return out


def leaks(secrets, *outputs):
    return {name: f for name, s in secrets.items() for f in [found(s, *outputs)] if f}


def public_core(cert):
    """The public number that every encoding of the matching private key also carries."""
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return int_bytes(pub.public_numbers().n)
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def stray_public_core(cert, data):
    """True if the key's public number appears in data without the 16 bytes that precede it in the certificate.

    Inside a certificate (whole or cut, as in K01) the number follows its SubjectPublicKeyInfo header; inside a
    private key encoding (PKCS#1, PKCS#8, SEC1) it follows other bytes. Raw, hex and HEX are searched."""
    der = cert.public_bytes(serialization.Encoding.DER)
    core = public_core(cert)
    i = der.index(core)
    for enc in (bytes, lambda b: b.hex().encode(), lambda b: b.hex().upper().encode()):
        c, ctx = enc(core), enc(der[i - 16:i])
        j = data.find(c)
        while j >= 0:
            if data[max(0, j - len(ctx)):j] != ctx:
                return True
            j = data.find(c, j + 1)
    return False


# --- census: the closed list of every input ---------------------------------------------------------------------
SCRIPTS = ("build.py", "check.py", "validators/run.py", "validators/v1_pyhanko.py", "validators/v3_openssl.py",
           "tools/fetch_jars.py", "validators/V2Probe.java")
OPTIONS = {"--out", "--no-measure", "--new-keys", "--sums-only", "--positive-control", "--build-dir"}
ENV = {"IPED3016_JARS", "IPED3016_PY"}
PROGRAMS = {"PY", "javac", "java", "openssl"}          # first element of every subprocess argv
SECRET_WORDS = re.compile(r"passw|passphrase|pkcs12|\.p12\b|\.pfx\b|getpass|\binput\(|api[_-]?key|bearer|"
                          r"authorization|System\.getenv|getProperty\(\"(?!java)", re.I)


# sha256 of the scripts (name and text) as the census counted them. A changed, new or removed script fails Census
# until its inputs are counted again and this value updated: the patterns of census() are the count of 2026-11-28,
# they do not see every way an input could enter (os.system, sys.argv, sys.stdin, a URL without user info).
CENSUS_AT = "6d2cb23216fd5e160cea40e7982b73237cb53ae8c8beedf97580000c7f8d13ac"


def census_digest(texts):
    return hashlib.sha256(b"".join(n.encode() + b"\0" + texts[n].encode("utf-8") + b"\0" for n in sorted(texts))).hexdigest()


def census(texts):
    """Problems (empty = every input is one of the known, secret-free ones)."""
    bad = []
    for name, t in sorted(texts.items()):
        for o in re.findall(r"add_argument\(\s*\"([^\"]+)\"", t):
            if o not in OPTIONS:
                bad.append(f"{name}: new option {o}")
        for v in re.findall(r"(?:environ(?:\.get)?[\[(]\s*|getenv\(\s*)\"([^\"]+)\"", t):
            if v not in ENV:
                bad.append(f"{name}: new environment variable {v}")
        if re.search(r"os\.environ(?!(\.get\(|\[)\")|getenv\((?!\")", t):
            bad.append(f"{name}: environment read not by a literal name")
        for prog in re.findall(r"subprocess\.\w+\(\s*\[\s*\"?([\w.]+)", t):
            if prog not in PROGRAMS:
                bad.append(f"{name}: new program {prog}")
        for url in re.findall(r"https?://[^\s\"'{}]+", t):
            if "@" in url:
                bad.append(f"{name}: URL with user info {url}")
        for m in SECRET_WORDS.finditer(t):
            bad.append(f"{name}: secret input {m.group(0)!r}")
        if "load_pem_private_key" in t and name != "build.py":
            bad.append(f"{name}: reads a private key")
    for name in ("build.py", "check.py"):
        if "subprocess" in texts.get(name, ""):
            bad.append(f"{name}: runs a program directly")
    return bad


def read_scripts():
    return {n: (ROOT / n).read_text(encoding="utf-8") for n in SCRIPTS}


class Census(unittest.TestCase):
    def test_every_input_is_known_and_secret_free(self):
        self.assertEqual(census(read_scripts()), [])

    def test_the_census_is_of_these_scripts(self):
        self.assertEqual(census_digest(read_scripts()), CENSUS_AT, "a script changed: count its inputs again (options, "
                         "environment, programs, URLs, key files), then set CENSUS_AT to this value")

    def test_every_script_is_in_the_census(self):
        code = {p.relative_to(ROOT).as_posix() for p in published_files(ROOT)
                if p.suffix in (".py", ".java", ".sh") and p.parent.name != "tests"}
        self.assertEqual(code, set(SCRIPTS))

    def test_private_key_read_only_from_keys_dir_without_password(self):
        t = read_scripts()["build.py"]
        self.assertEqual(re.findall(r"load_pem_private_key\((.*)\)", t), ["p.read_bytes(), None"])
        self.assertIn('kdir = HERE / "keys"', t)

    def test_positive_control(self):
        base = read_scripts()
        for name, add in (("build.py", 'ap.add_argument("--key-password")'),
                          ("validators/run.py", 'X = os.environ.get("PDF_SIGN_TOKEN")'),
                          ("validators/run.py", 'X = os.environ[k]'),
                          ("validators/v3_openssl.py", 'subprocess.run(["qpdf", "--password=x"])'),
                          ("tools/fetch_jars.py", 'u = "https://user:pw@repo1.maven.org/x"'),
                          ("validators/v1_pyhanko.py", "import getpass"),
                          ("check.py", "serialization.load_pem_private_key(b, None)")):
            t = dict(base)
            t[name] += "\n" + add + "\n"
            self.assertTrue(census(t), add)


@unittest.skipIf(x509 is None, "needs cryptography (installed with pyHanko)")
class PublishedFiles(unittest.TestCase):
    def setUp(self):
        self.certs = {p.name: x509.load_pem_x509_certificate(p.read_bytes()) for p in sorted((ROOT / "certs").glob("*"))}

    def test_no_private_key_in_published_files(self):
        files = list(published_files(ROOT))
        self.assertGreaterEqual(len(files), 40)
        for p in files:
            data = p.read_bytes()
            self.assertNotIn(PEM_PRIVATE, data, p)
            for cname, c in self.certs.items():
                self.assertFalse(stray_public_core(c, data), f"{p}: {cname} public number outside its certificate")

    def test_certificates_are_the_synthetic_test_pki(self):
        self.assertEqual(len(self.certs), 7)
        for c in self.certs.values():
            for n in (c.subject, c.issuer):
                self.assertEqual(n.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)[0].value,
                                 "Synthetic Test PKI (NOT REAL)")
                self.assertEqual(n.get_attributes_for_oid(x509.NameOID.COUNTRY_NAME)[0].value, "XX")

    def test_positive_control(self):
        k = rsa.generate_private_key(65537, 2048)
        ek = ec.generate_private_key(ec.SECP256R1())
        for key in (k, ek):
            subj = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "pc")])
            import datetime as dt
            c = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key())
                 .serial_number(1).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2027, 1, 1))
                 .sign(key, hashes.SHA256()))
            cder = c.public_bytes(serialization.Encoding.DER)
            kder = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
            a01 = (ROOT / "pdf" / "A01_pades_bb_single.pdf").read_bytes()
            self.assertFalse(stray_public_core(c, a01 + cder + cder.hex().encode() + cder[:len(cder) * 2 // 3]))
            for leak in (kder, kder.hex().encode(), kder.hex().upper().encode()):
                self.assertTrue(stray_public_core(c, a01 + cder + leak))


@unittest.skipIf(pyhanko is None, "needs pyHanko 0.37.0, which requires Python >= 3.10")
class BuildCanary(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="corpus-sec-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        shutil.copy(ROOT / "build.py", self.d / "build.py")

    def run_build(self, *args):
        return subprocess.run([sys.executable, "-B", str(self.d / "build.py"), *args], cwd=str(self.d),
                              capture_output=True, timeout=600)

    def secrets(self):
        out = {}
        for p in sorted((self.d / "keys").glob("*.key.pem")):
            pem = p.read_bytes()
            key = serialization.load_pem_private_key(pem, None)
            out.update({f"{p.name}:{k}": v for k, v in key_secrets(key, pem).items()})
        return out

    def outputs(self):
        return [p.read_bytes() for p in published_files(self.d)]   # every file except keys/

    def test_new_keys_do_not_come_out(self):
        r = self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out"))
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        s = self.secrets()
        self.assertEqual(len(list((self.d / "keys").glob("*.key.pem"))), 7)
        self.assertEqual(len(list((self.d / "out").glob("*.pdf"))), 17)
        self.assertEqual(leaks(s, r.stdout, r.stderr, *self.outputs()), {})
        # positive control: the same search finds each key in its own file, and in a PDF that carries it
        for p in (self.d / "keys").glob("*.key.pem"):
            self.assertIn(f"{p.name}:pem", leaks(s, p.read_bytes()))
        pdf = next((self.d / "out").glob("A01*.pdf")).read_bytes()
        der = s["alice.key.pem:pkcs8-der"]
        self.assertTrue(leaks(s, pdf + der.hex().encode()))
        self.assertTrue(leaks(s, r.stdout + base64.b64encode(s["alice.key.pem:d"])))

    def test_existing_keys_are_not_overwritten(self):
        self.assertEqual(self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out")).returncode, 0)
        before = {p.name: p.read_bytes() for p in (self.d / "keys").glob("*")}
        r = self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out2"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"already", r.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in (self.d / "keys").glob("*")}, before)

    def test_one_existing_key_is_enough_to_stop(self):
        (self.d / "keys").mkdir()
        for name in ("alice.key.pem", "ecdsa.key.pem", "other.key.pem"):
            with self.subTest(name=name):
                p = self.d / "keys" / name
                p.write_bytes(b"an original key")
                r = self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out"))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"already", r.stderr)
                self.assertEqual({q.name: q.read_bytes() for q in (self.d / "keys").glob("*")}, {name: b"an original key"})
                p.unlink()

    @unittest.skipUnless(os.name == "posix", "POSIX permission bits; on Windows a file takes the access list of its folder")
    def test_new_key_files_are_the_owners_only(self):
        old = os.umask(0)                 # the mode must come from build.py, not from the caller's umask
        self.addCleanup(os.umask, old)
        r = self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out"))
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        modes = {p.name: oct(p.stat().st_mode & 0o777) for p in (self.d / "keys").glob("*.key.pem")}
        self.assertEqual((len(modes), set(modes.values())), (7, {"0o600"}), modes)

    def test_corrupt_key_error_does_not_print_the_key(self):
        self.assertEqual(self.run_build("--new-keys", "--no-measure", "--out", str(self.d / "out")).returncode, 0)
        s = self.secrets()
        p = self.d / "keys" / "alice.key.pem"
        lines = p.read_bytes().splitlines(keepends=True)
        p.write_bytes(b"".join(lines[:-1]))           # END line removed: the PEM cannot be loaded
        r = self.run_build("--no-measure", "--out", str(self.d / "out3"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(leaks(s, r.stdout, r.stderr), {})
        body = [ln.strip() for ln in lines[1:-1]]
        self.assertFalse([ln for ln in body if ln in r.stdout + r.stderr])     # not even one line of the PEM
        # positive control: the whole key, or one line of it, echoed in stderr is found
        self.assertTrue(leaks(s, r.stderr + b"".join(lines)))
        self.assertTrue([ln for ln in body if ln in r.stderr + lines[1]])


if __name__ == "__main__":
    unittest.main()
