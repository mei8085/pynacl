Digital Signatures
==================

.. currentmodule:: nacl.signing

You can use a digital signature for many of the same reasons that you might
sign a paper document. A valid digital signature gives a recipient reason to
believe that the message was created by a known sender such that they cannot
deny sending it (authentication and non-repudiation) and that the message was
not altered in transit (integrity).

Digital signatures allow you to publish a public key, and then you can use your
private signing key to sign messages. Others who have your public key can then
use it to validate that your messages are actually authentic.


Example
-------

Signing and verifying a message without encoding the key or message

Signer's perspective (:class:`~nacl.signing.SigningKey`)

.. testcode::

    from nacl.signing import SigningKey

    # Generate a new random signing key
    signing_key = SigningKey.generate()

    # Sign a message with the signing key
    signed = signing_key.sign(b"Attack at Dawn")

    # Obtain the verify key for a given signing key
    verify_key = signing_key.verify_key

    # Serialize the verify key to send it to a third party
    verify_key_bytes = verify_key.encode()

Verifier's perspective (:class:`~nacl.signing.VerifyKey`)

.. testcode::

    from nacl.signing import VerifyKey

    # Create a VerifyKey object from a hex serialized public key
    verify_key = VerifyKey(verify_key_bytes)

    # Check the validity of a message's signature
    # The message and the signature can either be passed together, or
    # separately if the signature is decoded to raw bytes.
    # These are equivalent:
    verify_key.verify(signed)
    verify_key.verify(signed.message, signed.signature)

    # Alter the signed message text
    forged = signed[:-1] + bytes([int(signed[-1]) ^ 1])
    # Will raise nacl.exceptions.BadSignatureError, since the signature check
    # is failing
    verify_key.verify(forged)

.. testoutput::

    Traceback (most recent call last):
     ...
    nacl.exceptions.BadSignatureError: Signature was forged or corrupt


Example
-------

Signing and verifying a message encoded with HexEncoder

Signer's perspective (:class:`~nacl.signing.SigningKey`)

.. testcode::

    from nacl.encoding import HexEncoder
    from nacl.signing import SigningKey

    # Generate a new random signing key
    signing_key = SigningKey.generate()

    # Sign a message with the signing key
    signed_hex = signing_key.sign(b"Attack at Dawn", encoder=HexEncoder)

    # Obtain the verify key for a given signing key
    verify_key = signing_key.verify_key

    # Serialize the verify key to send it to a third party
    verify_key_hex = verify_key.encode(encoder=HexEncoder)

Verifier's perspective (:class:`~nacl.signing.VerifyKey`)

.. testcode::

    from nacl.encoding import HexEncoder
    from nacl.signing import VerifyKey

    # Create a VerifyKey object from a hex serialized public key
    verify_key = VerifyKey(verify_key_hex, encoder=HexEncoder)

    # Check the validity of a message's signature
    # The message and the signature can either be passed together, or
    # separately if the signature is decoded to raw bytes.
    # These are equivalent:
    verify_key.verify(signed_hex, encoder=HexEncoder)
    signature_bytes = HexEncoder.decode(signed_hex.signature)
    verify_key.verify(signed_hex.message, signature_bytes,
                      encoder=HexEncoder)

    # Alter the signed message text
    forged = signed_hex[:-1] + bytes([int(signed_hex[-1]) ^ 1])
    # Will raise nacl.exceptions.BadSignatureError, since the signature check
    # is failing
    verify_key.verify(forged)

.. testoutput::

    Traceback (most recent call last):
     ...
    nacl.exceptions.BadSignatureError: Signature was forged or corrupt


Example
-------

Signing and verifying a message encoded with Base64Encoder

Signer's perspective (:class:`~nacl.signing.SigningKey`)

.. testcode::

    from nacl.encoding import Base64Encoder
    from nacl.signing import SigningKey

    # Generate a new random signing key
    signing_key = SigningKey.generate()

    # Sign a message with the signing key
    signed_b64 = signing_key.sign(b"Attack at Dawn", encoder=Base64Encoder)

    # Obtain the verify key for a given signing key
    verify_key = signing_key.verify_key

    # Serialize the verify key to send it to a third party
    verify_key_b64 = verify_key.encode(encoder=Base64Encoder)

Verifier's perspective (:class:`~nacl.signing.VerifyKey`)

.. testcode::

    from nacl.encoding import Base64Encoder
    from nacl.signing import VerifyKey

    # Create a VerifyKey object from a base64 serialized public key
    verify_key = VerifyKey(verify_key_b64, encoder=Base64Encoder)

    # Check the validity of a message's signature
    # The message and the signature can either be passed together, or
    # separately if the signature is decoded to raw bytes.
    # These are equivalent:
    verify_key.verify(signed_b64, encoder=Base64Encoder)
    signature_bytes = Base64Encoder.decode(signed_b64.signature)
    verify_key.verify(signed_b64.message, signature_bytes,
                      encoder=Base64Encoder)

    # Alter the signed message text
    forged = signed_b64[:-1] + bytes([int(signed_b64[-1]) ^ 1])
    # Will raise nacl.exceptions.BadSignatureError, since the signature check
    # is failing
    verify_key.verify(forged)

.. testoutput::

    Traceback (most recent call last):
     ...
    nacl.exceptions.BadSignatureError: Signature was forged or corrupt


Streaming pre-hashed signatures with branches (Ed25519ph)
---------------------------------------------------------

Ed25519ph (RFC 8032) pre-hashes the message with SHA-512 before the
Ed25519 operation.  The low-level streaming state is available as
:class:`nacl.bindings.crypto_sign_ed25519ph_state`; the high-level
:class:`PrehashedContext` adds *branchable* progress: when several
messages share a long prefix, that prefix is accepted once and each
:meth:`~PrehashedContext.branch` inherits the progress accepted so far.
Every branch then appends its own suffix and completes its own signature
or verification, so the results correspond to each complete message and
its signer.

.. testcode::

    from nacl.signing import PrehashedContext, SigningKey

    # Fixed seed from the RFC 8032 section 7.3 Ed25519ph vector.
    key = SigningKey(
        bytes.fromhex(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
        )
    )

    # Multiple messages share this long prefix; accept the prefix once.
    prefix = b"header: shared routing prefix\n"
    progress = PrehashedContext()
    progress.update(prefix)

    # Branch per message.  Each branch inherits the prefix and advances
    # independently; the parent context remains usable.
    branch_one = progress.branch()
    branch_one.update(b"message one")
    signature_one = branch_one.sign(key)

    branch_two = progress.branch()
    branch_two.update(b"message two")
    signature_two = branch_two.sign(key)

    assert signature_one != signature_two
    assert key.verify_key.verify_prehashed(
        prefix + b"message one", signature_one
    )
    assert key.verify_key.verify_prehashed(
        prefix + b"message two", signature_two
    )

    # Verification follows the same branching workflow.
    verifier = key.verify_key.prehashed_verifier()
    verifier.update(prefix)
    check = verifier.branch()
    check.update(b"message one")
    assert check.verify(signature_one) is True

    # Contexts have an explicit completion state.  Completing a branch
    # does not complete the parent or any sibling branch.
    assert branch_one.finalized is True
    assert branch_two.finalized is True
    assert progress.finalized is False

Branching copies the accumulated SHA-512 state, so updates and completion
on one branch never affect the parent or a sibling.  Once
:meth:`~PrehashedContext.sign` or :meth:`~PrehashedContext.verify` has
run, the context is :attr:`~PrehashedContext.finalized` and further
updates, branches or completions raise
:class:`~nacl.exceptions.RuntimeError`.  Input is validated before the
hash state changes, so a rejected :meth:`~PrehashedContext.update` (for
example a ``str`` where bytes-like data is required) leaves the accepted
progress intact.

The signatures produced are standard Ed25519ph signatures and are byte
identical to the low-level ``crypto_sign_ed25519ph_*`` flow and the
RFC 8032 test vectors.  Sharing prefix progress only reuses the SHA-512
computation; the Ed25519ph domain separation and key-dependent
operations happen per complete message, so the shared progress introduces
no authentication relationship between different messages.  The existing
:meth:`SigningKey.sign` and :meth:`VerifyKey.verify` entry points keep
their plain Ed25519 byte semantics unchanged.

For the common key-bound case, :meth:`SigningKey.prehashed_signer` and
:meth:`VerifyKey.prehashed_verifier` return :class:`PrehashedSigner` and
:class:`PrehashedVerifier` contexts that bind the key for the whole branch
tree; :meth:`SigningKey.sign_prehashed` and
:meth:`VerifyKey.verify_prehashed` are the one-shot entry points.


Reference
---------

.. class:: SigningKey(seed, encoder)

    Private key for producing digital signatures using the Ed25519 algorithm.

    Signing keys are produced from a 32-byte (256-bit) random seed value. This
    value can be passed into the :class:`~nacl.signing.SigningKey` as a
    :func:`bytes` whose length is 32.

    .. warning:: This **must** be protected and remain secret. Anyone who knows
        the value of your :class:`~nacl.signing.SigningKey` or its seed can
        masquerade as you.

    :param bytes seed: Random 32-byte value (i.e. private key).
    :param encoder: A class that is able to decode the ``seed``.

    .. attribute:: verify_key

        An instance of :class:`~.nacl.signing.VerifyKey` (i.e. public key)
        that corresponds with the signing key.

    .. classmethod:: generate()

        Generates a random :class:`~nacl.signing.SigningKey` object

        :return: An instance of :class:`~nacl.signing.SigningKey`.

    .. method:: sign(message, encoder)

        Sign a message using this key.

        :param bytes message: The data to be signed.
        :param encoder: A class that is able to decode the signed message.

        :return: An instance of :class:`~nacl.signing.SignedMessage`.

    .. method:: sign_prehashed(message)

        Sign ``message`` with Ed25519ph (RFC 8032 pre-hashed Ed25519) and
        return the detached 64-byte signature.  The bytes are identical to
        the low-level ``crypto_sign_ed25519ph_final_create`` flow.

        :param bytes message: The complete message to sign.
        :return: The raw 64-byte Ed25519ph signature.
        :rtype: bytes

    .. method:: prehashed_signer()

        Return a key-bound, branchable streaming
        :class:`PrehashedSigner` for this key.

        :rtype: :class:`PrehashedSigner`

.. class:: VerifyKey(key, encoder)

    The public key counterpart to an Ed25519 :class:`~nacl.signing.SigningKey`
    for producing digital signatures.

    :param bytes key: A serialized Ed25519 public key.
    :param encoder: A class that is able to decode the ``key``.

    .. method:: verify(smessage, signature, encoder)

        Verifies the signature of a signed message.

        :param bytes smessage: The signed message to verify. This is either
            the original message or the concatenated signature and message.
        :param bytes signature: The signature of the message to verify against.
            If the value of ``smessage`` is the concatenated signature and message,
            this parameter can be ``None``.
        :param encoder: A class that is able to decode the secret message and
            signature.

        :return bytes: The message if successfully verified.

        :raises nacl.exceptions.BadSignatureError: This is raised if the
            signature is invalid.

    .. method:: verify_prehashed(message, signature)

        Verify an Ed25519ph detached ``signature`` over the complete
        ``message`` using the standard RFC 8032 pre-hash semantics.

        :param bytes message: The complete message whose pre-hash was signed.
        :param bytes signature: The 64-byte Ed25519ph signature.
        :return: ``True`` if the signature is valid.
        :raises nacl.exceptions.BadSignatureError: This is raised if the
            signature is invalid.

    .. method:: prehashed_verifier()

        Return a key-bound, branchable streaming
        :class:`PrehashedVerifier` for this key.

        :rtype: :class:`PrehashedVerifier`

.. class:: SignedMessage()

    A bytes subclass that holds a messaged that has been signed by a
    :class:`SigningKey`.

    .. attribute:: signature

        The signature contained within the
        :class:`~nacl.signing.SignedMessage`.

    .. attribute:: message

        The message contained within the :class:`~nacl.signing.SignedMessage`.

.. class:: PrehashedContext()

    Key-agnostic, branchable streaming progress for Ed25519ph signatures.
    The context accumulates message bytes with :meth:`update`;
    :meth:`branch` (and the :meth:`copy`, :meth:`fork` and :meth:`clone`
    aliases) returns an independent context inheriting the accepted
    progress.  Completion is performed with :meth:`sign(signing_key)` or
    :meth:`verify(signature, verify_key)`.

    .. attribute:: finalized

        ``True`` once the context has been completed by signing or
        verification.  A finalized context rejects further updates,
        branching and completion with
        :class:`~nacl.exceptions.RuntimeError`.

    .. method:: update(data)

        Append the next bytes-like chunk (``bytes``, ``bytearray`` or
        ``memoryview``) to the message pre-hash.  Invalid input raises
        :class:`~nacl.exceptions.TypeError` without changing the state.

    .. method:: branch()

        Return an independent branch with a byte-for-byte copy of the
        accumulated pre-hash state.  The parent remains active and
        usable; branches advance independently.

    .. method:: sign(signing_key)

        Finalize the pre-hash and return the 64-byte Ed25519ph signature.
        ``signing_key`` is a :class:`SigningKey`, a 32-byte seed or a
        64-byte Ed25519 secret key.

    .. method:: verify(signature, verify_key)

        Finalize the pre-hash and check the 64-byte Ed25519ph
        ``signature`` against ``verify_key`` (a :class:`VerifyKey` or a
        32-byte public key).  Returns ``True`` or raises
        :class:`~nacl.exceptions.BadSignatureError`.

.. class:: PrehashedSigner(signing_key)

    Key-bound variant of :class:`PrehashedContext`, normally created via
    :meth:`SigningKey.prehashed_signer`.  :meth:`branch` inherits the
    bound :class:`SigningKey`, and :meth:`sign` takes no key argument.
    :meth:`finalize` is an alias for :meth:`sign`.

.. class:: PrehashedVerifier(verify_key)

    Key-bound variant of :class:`PrehashedContext`, normally created via
    :meth:`VerifyKey.prehashed_verifier`.  :meth:`branch` inherits the
    bound :class:`VerifyKey`, and :meth:`verify(signature)` takes only the
    signature.  :meth:`finalize(signature)` is an alias for
    :meth:`verify`.

Ed25519
-------

Ed25519 is a public-key signature system with several attractive features:

* **Fast single-signature verification:** Ed25519 takes only 273364 cycles
  to verify a signature on Intel's widely deployed Nehalem/Westmere lines of
  CPUs. (This performance measurement is for short messages; for very long
  messages, verification time is dominated by hashing time.) Nehalem and
  Westmere include all Core i7, i5, and i3 CPUs released between 2008 and
  2010, and most Xeon CPUs released in the same period.
* **Even faster batch verification:** Ed25519 performs a batch of 64
  separate signature verifications (verifying 64 signatures of 64 messages
  under 64 public keys) in only 8.55 million cycles, i.e., under 134000
  cycles per signature. Ed25519 fits easily into L1 cache, so contention
  between cores is negligible: a quad-core 2.4GHz Westmere verifies 71000
  signatures per second, while keeping the maximum verification latency
  below 4 milliseconds.
* **Very fast signing:** Ed25519 takes only 87548 cycles to sign a
  message. A quad-core 2.4GHz Westmere signs 109000 messages per second.
* **Fast key generation:** Key generation is almost as fast as signing. There
  is a slight penalty for key generation to obtain a secure random number
  from the operating system; /dev/urandom under Linux costs about 6000
  cycles.
* **High security level:** This system has a 2^128 security target; breaking it
  has similar difficulty to breaking NIST P-256, RSA with ~3000-bit keys,
  strong 128-bit block ciphers, etc. The best attacks known actually cost
  more than 2^140 bit operations on average, and degrade quadratically in
  success probability as the number of bit operations drops.
* **Collision resilience:** Hash-function collisions do not break this system.
  This adds a layer of defense against the possibility of weakness in the
  selected hash function.
* **No secret array indices:** Ed25519 never reads or writes data from secret
  addresses in RAM; the pattern of addresses is completely predictable.
  Ed25519 is therefore immune to cache-timing attacks, hyperthreading
  attacks, and other side-channel attacks that rely on leakage of addresses
  through the CPU cache.
* **No secret branch conditions:** Ed25519 never performs conditional branches
  based on secret data; the pattern of jumps is completely predictable.
  Ed25519 is therefore immune to side-channel attacks that rely on leakage of
  information through the branch-prediction unit.
* **Small signatures:** Ed25519 signatures are only 512-bits (64 bytes), one
  of the smallest signature sizes available.
* **Small keys:** Ed25519 keys are only 256-bits (32 bytes), making them small
  enough to easily copy and paste. Ed25519 also allows the public key to be
  derived from the private key, meaning that it doesn't need to be included
  in a serialized private key in cases you want both.
* **Deterministic:** Unlike (EC)DSA, Ed25519 does not rely on an entropy
  source when signing messages (which has lead to `catastrophic private key <https://arstechnica.com/gaming/2010/12/ps3-hacked-through-poor-implementation-of-cryptography/>`_
  compromises), but instead computes signature nonces from a combination of
  a hash of the signing key's "seed" and the message to be signed. This
  avoids using an entropy source for nonces, which can be a potential attack
  vector if the entropy source is not generating good random numbers. Even a
  single reused nonce can lead to a complete disclosure of the private key in
  these schemes, which Ed25519 avoids entirely by being deterministic instead
  of tied to an entropy source.

The numbers 87548 and 273364 shown above are official
`eBATS <https://bench.cr.yp.to/>`_ reports for a Westmere CPU (Intel Xeon E5620,
hydra2).

Ed25519 signatures are elliptic-curve signatures, carefully engineered at
several levels of design and implementation to achieve very high speeds without
compromising security.


Algorithm
~~~~~~~~~

* **Signatures:** `Ed25519 digital signature system <https://ed25519.cr.yp.to/>`_

.. image:: _static/ed25519.png

:k: Ed25519 private key (passed into :class:`~nacl.signing.SigningKey`)
:A: Ed25519 public key derived from k
:M: message to be signed
:R: a deterministic nonce value calculated from a combination of private key
    data RH and the message M
:S: Ed25519 signature
