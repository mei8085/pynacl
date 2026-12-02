import nacl.bindings as b
import nacl.exceptions as exc

# secretstream auth failure taxonomy (full wheel on this host)
k = b.crypto_secretstream_xchacha20poly1305_keygen()
st = b.crypto_secretstream_xchacha20poly1305_state()
hdr = b.crypto_secretstream_xchacha20poly1305_init_push(st, k)
ct = b.crypto_secretstream_xchacha20poly1305_push(st, b"stream-msg")
rst = b.crypto_secretstream_xchacha20poly1305_state()
b.crypto_secretstream_xchacha20poly1305_init_pull(rst, hdr, k)
bad = ct[:-1] + bytes([ct[-1] ^ 0x01])
try:
    b.crypto_secretstream_xchacha20poly1305_pull(rst, bad)
except BaseException as e:
    print("secretstream tamper ->", type(e).__module__ + "." + type(e).__name__, "|", e)
    print("  issubclass nacl.RuntimeError:", isinstance(e, exc.RuntimeError),
          "| issubclass builtins.RuntimeError:", isinstance(e, RuntimeError),
          "| CryptoError:", isinstance(e, exc.CryptoError),
          "| BadSignature:", isinstance(e, exc.BadSignatureError),
          "| Unavailable:", isinstance(e, exc.UnavailableError))

# hierarchy catch relationships
print("\nUnavailableError MRO:", [c.__name__ for c in exc.UnavailableError.__mro__])
print("catch nacl.exceptions.RuntimeError catches Unavailable:",
      issubclass(exc.UnavailableError, exc.RuntimeError))
print("catch builtins.RuntimeError catches nacl Unavailable:",
      issubclass(exc.UnavailableError, RuntimeError))
print("BadSignatureError is CryptoError:", issubclass(exc.BadSignatureError, exc.CryptoError))
print("UnavailableError is NOT BadSignatureError:", not issubclass(exc.UnavailableError, exc.BadSignatureError))

# SealedBox with public key raises builtin TypeError
import nacl.public as pub
pk = pub.PublicKey(b"P"*32)
sb = pub.SealedBox(pk)
try:
    sb.decrypt(b"x"*48)
except BaseException as e:
    print("\nSealedBox(pub).decrypt ->", type(e).__module__ + "." + type(e).__name__, "| is nacl CryptoError:", isinstance(e, exc.CryptoError))
