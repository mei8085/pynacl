import sys
sys.path.insert(0, "/srv/fb2/mei8085/0719-pynacl-5-a961e9f9/src")
import nacl
import nacl.bindings as b
import nacl.exceptions as exc
from nacl._sodium import ffi, lib

print("nacl file:", nacl.__file__)
print("_sodium:", nacl._sodium.__file__)
print("flags:", {
    "core_ed25519": b.has_crypto_core_ed25519,
    "scrypt": b.has_crypto_pwhash_scryptsalsa208sha256,
    "scalarmult_ed25519": b.has_crypto_scalarmult_ed25519,
    "siphashx24": b.has_crypto_shorthash_siphashx24,
})
for c in ["PYNACL_HAS_CRYPTO_CORE_ED25519","PYNACL_HAS_CRYPTO_PWHASH_SCRYPTSALSA208SHA256",
          "PYNACL_HAS_CRYPTO_SCALARMULT_ED25519","PYNACL_HAS_CRYPTO_SHORTHASH_SIPHASHX24"]:
    print("lib", c, "=", getattr(lib, c))

def probe(label, fn):
    try:
        r = fn()
        print(f"[OK]   {label}: {repr(r)[:80]}")
    except BaseException as e:
        print(f"[RAISE] {label}: {type(e).__module__}.{type(e).__name__}: {str(e)[:100]} "
              f"| Unavailable={isinstance(e, exc.UnavailableError)} CryptoError={isinstance(e, exc.CryptoError)}")

zero32 = b"\x00"*32
probe("core_ed25519_scalar_invert (gated)", lambda: b.crypto_core_ed25519_scalar_invert(zero32))
probe("core_ed25519_is_valid_point (gated)", lambda: b.crypto_core_ed25519_is_valid_point(zero32))
probe("scalarmult_ed25519_base (gated)", lambda: b.crypto_scalarmult_ed25519_base(zero32))
probe("siphashx24 (gated)", lambda: b.crypto_shorthash_siphashx24(b"abc", b"k"*16))
probe("scrypt_ll (gated)", lambda: b.crypto_pwhash_scryptsalsa208sha256_ll(b"pw", b"salt"+b"\0"*24, 2, 8, 1, dklen=32))
probe("scrypt_str_verify (gated)", lambda: b.crypto_pwhash_scryptsalsa208sha256_str_verify(b"x"*101, b"pw"))

# family constants for gated families collapse to 0
print("collapsed constants:",
      "core_BYTES=", b.crypto_core_ed25519_BYTES,
      "scrypt_STRBYTES=", b.crypto_pwhash_scryptsalsa208sha256_STRBYTES,
      "siphashx XBYTES=", b.crypto_shorthash_siphashx24_BYTES)

# Algorithms that must still work in minimal build
import nacl.secret, nacl.signing, nacl.public, nacl.hash
key32=b"K"*32
probe("SecretBox XSalsa20-Poly1305 roundtrip", lambda: nacl.secret.SecretBox(key32).decrypt(nacl.secret.SecretBox(key32).encrypt(b"minimal-ok")))
sk = nacl.signing.SigningKey(b"S"*32)
probe("Ed25519 sign/verify", lambda: sk.verify_key.verify(sk.sign(b"minimal-ok")))
priv = nacl.public.PrivateKey.generate()
box = nacl.public.Box(priv, priv.public_key)
probe("Box Curve25519+XSalsa roundtrip", lambda: box.decrypt(box.encrypt(b"minimal-ok")))
probe("chacha20poly1305-ietf roundtrip", lambda: b.crypto_aead_chacha20poly1305_ietf_decrypt(
    b.crypto_aead_chacha20poly1305_ietf_encrypt(b"m", None, b"N"*12, key32), None, b"N"*12, key32) == b"m")
probe("xchacha20poly1305-ietf roundtrip", lambda: b.crypto_aead_xchacha20poly1305_ietf_decrypt(
    b.crypto_aead_xchacha20poly1305_ietf_encrypt(b"m", None, b"N"*24, key32), None, b"N"*24, key32) == b"m")
probe("aes256gcm is_available on this host", lambda: lib.crypto_aead_aes256gcm_is_available())
probe("aes256gcm roundtrip", lambda: b.crypto_aead_aes256gcm_decrypt(
    b.crypto_aead_aes256gcm_encrypt(b"m", None, b"N"*12, key32), None, b"N"*12, key32) == b"m")
probe("aegis256 roundtrip", lambda: b.crypto_aead_aegis256_decrypt(
    b.crypto_aead_aegis256_encrypt(b"m", None, b"N"*32, key32), None, b"N"*32, key32) == b"m")
probe("aegis128l roundtrip", lambda: b.crypto_aead_aegis128l_decrypt(
    b.crypto_aead_aegis128l_encrypt(b"m", None, b"N"*16, key32), None, b"N"*16, key32) == b"m")
probe("argon2id str verify (universal pwhash)", lambda: b.crypto_pwhash_str_verify(
    b.crypto_pwhash_str_alg(b"pw", b.crypto_pwhash_argon2id_OPSLIMIT_INTERACTIVE,
                            b.crypto_pwhash_argon2id_MEMLIMIT_INTERACTIVE, b.crypto_pwhash_ALG_ARGON2ID13), b"pw"))
probe("siphash24 (always present)", lambda: b.crypto_shorthash_siphash24(b"abc", b"k"*16).hex())
probe("blake2b generichash", lambda: b.crypto_generichash_blake2b_salt_personal(b"abc").hex()[:16])
probe("kx keypair", lambda: b.crypto_kx_keypair()[0].hex()[:16])
probe("secretstream roundtrip", lambda: None)  # detailed separately below

# secretstream detailed
def ss():
    k = b.crypto_secretstream_xchacha20poly1305_keygen()
    st = b.crypto_secretstream_xchacha20poly1305_state()
    hdr = b.crypto_secretstream_xchacha20poly1305_init_push(st, k)
    ct = b.crypto_secretstream_xchacha20poly1305_push(st, b"stream-msg")
    rst = b.crypto_secretstream_xchacha20poly1305_state()
    b.crypto_secretstream_xchacha20poly1305_init_pull(rst, hdr, k)
    pt, tag = b.crypto_secretstream_xchacha20poly1305_pull(rst, ct)
    return pt == b"stream-msg", tag
probe("secretstream push/pull", ss)

# high-level availability attributes under minimal build
import nacl.pwhash.scrypt as sc
print("nacl.pwhash.scrypt.AVAILABLE =", sc.AVAILABLE)
import nacl.hashlib as hl
print("nacl.hashlib.SCRYPT_AVAILABLE =", hl.SCRYPT_AVAILABLE)
print("nacl.hash.SIPHASHX_AVAILABLE =", nacl.hash.SIPHASHX_AVAILABLE)
