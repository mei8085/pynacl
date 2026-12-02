import sys, inspect, platform, traceback
sys.path.insert(0, "/srv/fb2/mei8085/0719-pynacl-5-a961e9f9/.analysis")
import nacl
import nacl.bindings as b
from nacl._sodium import ffi, lib
import nacl.exceptions as exc

print("python:", sys.version.split()[0], platform.machine())
print("nacl version:", nacl.__version__)
print("nacl file:", nacl.__file__)
print("_sodium:", nacl._sodium.__file__)
try:
    print("sodium_version_string:", ffi.string(lib.sodium_version_string()).decode())
except Exception as e:
    print("sodium_version_string err:", e)

print("\n== compile-time capability flags (Python-level) ==")
for name in ["has_crypto_core_ed25519",
             "has_crypto_pwhash_scryptsalsa208sha256",
             "has_crypto_scalarmult_ed25519",
             "has_crypto_shorthash_siphashx24"]:
    print(f"{name} = {getattr(b, name)!r}")

print("PYNACL constants via lib:",
      "CORE_ED25519=", getattr(lib, "PYNACL_HAS_CRYPTO_CORE_ED25519", "<missing>"),
      "SCALARMULT_ED25519=", getattr(lib, "PYNACL_HAS_CRYPTO_SCALARMULT_ED25519", "<missing>"),
      "SIPHASHX24=", getattr(lib, "PYNACL_HAS_CRYPTO_SHORTHASH_SIPHASHX24", "<missing>"),
      "SCRYPT=", getattr(lib, "PYNACL_HAS_CRYPTO_PWHASH_SCRYPTSALSA208SHA256", "<missing>"))

print("\n== runtime hardware probe ==")
try:
    print("crypto_aead_aes256gcm_is_available() =", lib.crypto_aead_aes256gcm_is_available())
except Exception as e:
    print("aes256gcm_is_available raised:", type(e).__name__, e)

cpu_flags = set()
try:
    for line in open("/proc/cpuinfo"):
        if line.startswith("flags"):
            cpu_flags.update(line.split(":")[1].split())
            break
except Exception as e:
    print("cpuinfo err", e)
for f in ["aes", "avx", "avx2", "sse4_1", "sse2", "neon", "asimd"]:
    print(f"cpu flag {f}: {f in cpu_flags}")

def probe(label, fn):
    print(f"\n-- {label} --")
    try:
        r = fn()
        print("OK ->", repr(r)[:120])
    except BaseException as e:
        print(f"RAISED {type(e).__module__}.{type(e).__name__}: {str(e)[:160]}")
        print("   MRO:", [c.__name__ for c in type(e).__mro__][:6])
        print("   is CryptoError:", isinstance(e, exc.CryptoError),
              "| is UnavailableError:", isinstance(e, exc.UnavailableError),
              "| is BadSignatureError:", isinstance(e, exc.BadSignatureError),
              "| is RuntimeError(nacl):", isinstance(e, exc.RuntimeError))

key32 = b"K"*32
nonce12 = b"N"*12
nonce24 = b"N"*24
msg = b"hello-availability-policy"

# AES-256-GCM call path (hardware gated)
def aesgcm_roundtrip():
    ct = b.crypto_aead_aes256gcm_encrypt(msg, None, nonce12, key32)
    pt = b.crypto_aead_aes256gcm_decrypt(ct, None, nonce12, key32)
    assert pt == msg
    return f"ct len={len(ct)}"
probe("aes256gcm encrypt+decrypt roundtrip", aesgcm_roundtrip)

def aesgcm_tamper():
    ct = b.crypto_aead_aes256gcm_encrypt(msg, None, nonce12, key32)
    bad = ct[:-1] + bytes([ct[-1] ^ 0x01])
    return b.crypto_aead_aes256gcm_decrypt(bad, None, nonce12, key32)
probe("aes256gcm tampered ciphertext", aesgcm_tamper)

# ChaCha20-Poly1305 IETF (always software)
def chacha_roundtrip():
    ct = b.crypto_aead_chacha20poly1305_ietf_encrypt(msg, b"aad", nonce12, key32)
    pt = b.crypto_aead_chacha20poly1305_ietf_decrypt(ct, b"aad", nonce12, key32)
    assert pt == msg
    return f"ct len={len(ct)}"
probe("chacha20poly1305-ietf roundtrip", chacha_roundtrip)

def chacha_tamper():
    ct = b.crypto_aead_chacha20poly1305_ietf_encrypt(msg, None, nonce12, key32)
    bad = ct[:-1] + bytes([ct[-1] ^ 0x01])
    return b.crypto_aead_chacha20poly1305_ietf_decrypt(bad, None, nonce12, key32)
probe("chacha20poly1305-ietf tampered", chacha_tamper)

# SecretBox (XSalsa20-Poly1305)
import nacl.secret, nacl.signing, nacl.public
sb = nacl.secret.SecretBox(key32)
enc = sb.encrypt(msg)
probe("SecretBox roundtrip", lambda: sb.decrypt(enc))
def sb_tamper():
    raw = bytes(enc)
    bad = raw[:-1] + bytes([raw[-1] ^ 0xFF])
    return sb.decrypt(bad)
probe("SecretBox tampered", sb_tamper)

# Signing
sk = nacl.signing.SigningKey(b"S"*32)
sv = sk.sign(msg)
vk = sk.verify_key
probe("VerifyKey.verify good", lambda: vk.verify(sv))
def sig_tamper():
    raw = bytes(sv)
    bad = raw[:-1] + bytes([raw[-1] ^ 0x01])
    return vk.verify(bad)
probe("VerifyKey.verify tampered", sig_tamper)

# Box
priv = nacl.public.PrivateKey.generate()
pub = priv.public_key
box = nacl.public.Box(priv, pub)
benc = box.encrypt(msg)
probe("Box roundtrip", lambda: box.decrypt(benc))
def box_tamper():
    raw = bytes(benc)
    bad = raw[:-1] + bytes([raw[-1] ^ 0xFF])
    return box.decrypt(bad)
probe("Box tampered", box_tamper)

# Secretstream
def stream_tamper():
    key = b.crypto_secretstream_xchacha20poly1305_keygen()
    st = b.crypto_secretstream_xchacha20poly1305_state()
    header, st2 = b.crypto_secretstream_xchacha20poly1305_init_push(st, key)
    ct, tag = b.crypto_secretstream_xchacha20poly1305_push(st2, msg)
    rst = b.crypto_secretstream_xchacha20poly1305_state()
    b.crypto_secretstream_xchacha20poly1305_init_pull(rst, header, key)
    bad = ct[:-1] + bytes([ct[-1] ^ 0x01])
    return b.crypto_secretstream_xchacha20poly1305_pull(rst, bad)
probe("secretstream pull tampered", stream_tamper)

# capability-gated optional op: ed25519 core scalar invert (only if flag)
def core_op():
    return b.crypto_core_ed25519_scalar_invert(b"\x01" + b"\x00"*31)
probe("crypto_core_ed25519_scalar_invert", core_op)

# scrypt high-level availability attribute
import nacl.pwhash.scrypt as sc
print("\nnacl.pwhash.scrypt.AVAILABLE =", sc.AVAILABLE)
import nacl.hashlib as hl
print("nacl.hashlib.SCRYPT_AVAILABLE =", hl.SCRYPT_AVAILABLE)
import nacl.hash as hh
print("nacl.hash.SIPHASHX_AVAILABLE =", hh.SIPHASHX_AVAILABLE)

# enumerate callable exports vs module attributes that are functions
callable_names = [n for n in b.__all__ if callable(getattr(b, n, None))]
const_names = [n for n in b.__all__ if not callable(getattr(b, n, None))]
print(f"\nbindings __all__ entries: {len(b.__all__)}; callable: {len(callable_names)}; non-callable constants: {len(const_names)}")
missing = [n for n in b.__all__ if not hasattr(b, n)]
print("names in __all__ but missing attribute:", missing)
