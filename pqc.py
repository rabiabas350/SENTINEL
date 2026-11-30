# ML-DSA-65 (Dilithium) signing via the pqcrypto library. No fallback to RSA/ECC on purpose.
# Extra layers: private keys are encrypted at rest with AES-256-GCM, and stored records are protected with HMAC-SHA256.
import os, base64, hashlib, hmac, secrets
try:
    from pqcrypto.sign.ml_dsa_65 import generate_keypair, sign as _sign, verify as _verify
except ImportError as e:
    raise SystemExit("pqcrypto with ML-DSA not found. Run: pip install pqcrypto  (needs pqcrypto>=0.3.4). Details: %s" % e)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")
KEYDIR = os.path.join(INST, "keys")
ALG = "ML-DSA-65"
MAGIC = b"SNTL1"                      # marks an AES-256-GCM sealed key file

def sha256(b): return hashlib.sha256(b).hexdigest()

def _master():
    """32-byte master key: env SENTINEL_MASTER_KEY (hex) or instance/master.key (auto-created)."""
    env = os.environ.get("SENTINEL_MASTER_KEY")
    if env: return bytes.fromhex(env)[:32].ljust(32, b"\0")
    os.makedirs(INST, exist_ok=True)
    p = os.path.join(INST, "master.key")
    if not os.path.exists(p):
        with open(p, "wb") as f: f.write(secrets.token_bytes(32))
        try: os.chmod(p, 0o600)
        except OSError: pass
    with open(p, "rb") as f: return f.read()

def seal(data: bytes, aad=b"sentinel") -> bytes:
    n = secrets.token_bytes(12); return MAGIC + n + AESGCM(_master()).encrypt(n, data, aad)
def unseal(blob: bytes, aad=b"sentinel") -> bytes:
    if not blob.startswith(MAGIC): return blob          # legacy plain key file
    b = blob[len(MAGIC):]; return AESGCM(_master()).decrypt(b[:12], b[12:], aad)

def hmac_tag(msg: str) -> str:
    """HMAC-SHA256 with a key derived from the master key; detects tampering of stored records."""
    k = hashlib.sha256(b"hmac|" + _master()).digest()
    return hmac.new(k, msg.encode(), hashlib.sha256).hexdigest()
def hmac_ok(msg: str, tag: str) -> bool: return hmac.compare_digest(hmac_tag(msg), tag or "")

def new_key(version):
    os.makedirs(KEYDIR, exist_ok=True)
    pub, sec = generate_keypair()
    p = os.path.join(KEYDIR, "v%d.sec" % version)
    with open(p, "wb") as f: f.write(seal(sec, b"key%d" % version))
    try: os.chmod(p, 0o600)
    except OSError: pass
    return base64.b64encode(pub).decode()
def _load(version):
    with open(os.path.join(KEYDIR, "v%d.sec" % version), "rb") as f: blob = f.read()
    return unseal(blob, b"key%d" % version) if blob.startswith(MAGIC) else blob
def sign(version, msg: bytes): return base64.b64encode(_sign(_load(version), msg)).decode()
def verify(pub_b64, msg: bytes, sig_b64):
    try:
        r = _verify(base64.b64decode(pub_b64), msg, base64.b64decode(sig_b64))
        return r is not False          # old versions raise on failure, new ones return bool
    except Exception:
        return False
