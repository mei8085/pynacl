# Copyright 2013 Donald Stufft and individual contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from __future__ import annotations

import nacl.bindings
from nacl import encoding
from nacl import exceptions as exc
from nacl.public import (
    PrivateKey as _Curve25519_PrivateKey,
)
from nacl.public import (
    PublicKey as _Curve25519_PublicKey,
)
from nacl.utils import StringFixer, random


class SignedMessage(bytes):
    """
    A bytes subclass that holds a message that has been signed by a
    :class:`SigningKey`.
    """

    _signature: bytes
    _message: bytes

    @classmethod
    def _from_parts(
        cls, signature: bytes, message: bytes, combined: bytes
    ) -> SignedMessage:
        obj = cls(combined)
        obj._signature = signature
        obj._message = message
        return obj

    @property
    def signature(self) -> bytes:
        """
        The signature contained within the :class:`SignedMessage`.
        """
        return self._signature

    @property
    def message(self) -> bytes:
        """
        The message contained within the :class:`SignedMessage`.
        """
        return self._message


class VerifyKey(encoding.Encodable, StringFixer):
    """
    The public key counterpart to an Ed25519 SigningKey for producing digital
    signatures.

    :param key: [:class:`bytes`] Serialized Ed25519 public key
    :param encoder: A class that is able to decode the `key`
    """

    def __init__(
        self, key: bytes, encoder: encoding.Encoder = encoding.RawEncoder
    ):
        # Decode the key
        key = encoder.decode(key)
        if not isinstance(key, bytes):
            raise exc.TypeError("VerifyKey must be created from 32 bytes")

        if len(key) != nacl.bindings.crypto_sign_PUBLICKEYBYTES:
            raise exc.ValueError(
                f"The key must be exactly {nacl.bindings.crypto_sign_PUBLICKEYBYTES} bytes long",
            )

        self._key = key

    def __bytes__(self) -> bytes:
        return self._key

    def __hash__(self) -> int:
        return hash(bytes(self))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return nacl.bindings.sodium_memcmp(bytes(self), bytes(other))

    def __ne__(self, other: object) -> bool:
        return not (self == other)

    def verify(
        self,
        smessage: bytes,
        signature: bytes | None = None,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> bytes:
        """
        Verifies the signature of a signed message, returning the message
        if it has not been tampered with else raising
        :class:`~nacl.exceptions.BadSignatureError`.

        :param smessage: [:class:`bytes`] Either the original messaged or a
            signature and message concated together.
        :param signature: [:class:`bytes`] If an unsigned message is given for
            smessage then the detached signature must be provided.
        :param encoder: A class that is able to decode the secret message and
            signature.
        :rtype: :class:`bytes`
        """
        if signature is not None:
            # If we were given the message and signature separately, validate
            #   signature size and combine them.
            if not isinstance(signature, bytes):
                raise exc.TypeError(
                    "Verification signature must be created from "
                    f"{nacl.bindings.crypto_sign_BYTES} bytes",
                )

            if len(signature) != nacl.bindings.crypto_sign_BYTES:
                raise exc.ValueError(
                    "The signature must be exactly "
                    f"{nacl.bindings.crypto_sign_BYTES} bytes long",
                )

            smessage = signature + encoder.decode(smessage)
        else:
            # Decode the signed message
            smessage = encoder.decode(smessage)

        return nacl.bindings.crypto_sign_open(smessage, self._key)

    def prehashed_verifier(self) -> PrehashedVerifier:
        """
        Create a branchable streaming Ed25519ph verifier bound to this key.

        Feed the message with :meth:`PrehashedVerifier.update`, branch the
        accumulated progress with :meth:`PrehashedVerifier.branch` and
        complete each branch with :meth:`PrehashedVerifier.verify`.

        :rtype: :class:`PrehashedVerifier`
        """
        return PrehashedVerifier(self)

    #: Alias for :meth:`prehashed_verifier`.
    streaming_prehashed_verifier = prehashed_verifier

    #: Alias for :meth:`prehashed_verifier`.
    ed25519ph_verifier = prehashed_verifier

    #: Alias for :meth:`prehashed_verifier`.
    prehash_verifier = prehashed_verifier

    #: Alias for :meth:`prehashed_verifier`.
    verify_prehashed_stream = prehashed_verifier

    def verify_prehashed(self, message: bytes, signature: bytes) -> bool:
        """
        Verify an Ed25519ph (RFC 8032 pre-hashed Ed25519) detached
        ``signature`` over the complete ``message``.

        This is the one-shot counterpart of
        :meth:`prehashed_verifier`; the signature bytes use the standard
        Ed25519ph encoding and are not interchangeable with plain
        :meth:`verify` signatures.

        :param message: The complete message whose pre-hash was signed.
        :param signature: The 64-byte Ed25519ph signature.
        :return: ``True`` when the signature is valid.
        :raises ~nacl.exceptions.BadSignatureError: if verification fails.
        """
        verifier = self.prehashed_verifier()
        verifier.update(message)
        return verifier.verify(signature)

    def to_curve25519_public_key(self) -> _Curve25519_PublicKey:
        """
        Converts a :class:`~nacl.signing.VerifyKey` to a
        :class:`~nacl.public.PublicKey`

        :rtype: :class:`~nacl.public.PublicKey`
        """
        raw_pk = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(self._key)
        return _Curve25519_PublicKey(raw_pk)


class SigningKey(encoding.Encodable, StringFixer):
    """
    Private key for producing digital signatures using the Ed25519 algorithm.

    Signing keys are produced from a 32-byte (256-bit) random seed value. This
    value can be passed into the :class:`~nacl.signing.SigningKey` as a
    :func:`bytes` whose length is 32.

    .. warning:: This **must** be protected and remain secret. Anyone who knows
        the value of your :class:`~nacl.signing.SigningKey` or it's seed can
        masquerade as you.

    :param seed: [:class:`bytes`] Random 32-byte value (i.e. private key)
    :param encoder: A class that is able to decode the seed

    :ivar: verify_key: [:class:`~nacl.signing.VerifyKey`] The verify
        (i.e. public) key that corresponds with this signing key.
    """

    def __init__(
        self,
        seed: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ):
        # Decode the seed
        seed = encoder.decode(seed)
        if not isinstance(seed, bytes):
            raise exc.TypeError(
                "SigningKey must be created from a 32 byte seed"
            )

        # Verify that our seed is the proper size
        if len(seed) != nacl.bindings.crypto_sign_SEEDBYTES:
            raise exc.ValueError(
                "The seed must be exactly "
                f"{nacl.bindings.crypto_sign_SEEDBYTES} bytes long"
            )

        public_key, secret_key = nacl.bindings.crypto_sign_seed_keypair(seed)

        self._seed = seed
        self._signing_key = secret_key
        self.verify_key = VerifyKey(public_key)

    def __bytes__(self) -> bytes:
        return self._seed

    def __hash__(self) -> int:
        return hash(bytes(self))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return nacl.bindings.sodium_memcmp(bytes(self), bytes(other))

    def __ne__(self, other: object) -> bool:
        return not (self == other)

    @classmethod
    def generate(cls) -> SigningKey:
        """
        Generates a random :class:`~nacl.signing.SigningKey` object.

        :rtype: :class:`~nacl.signing.SigningKey`
        """
        return cls(
            random(nacl.bindings.crypto_sign_SEEDBYTES),
            encoder=encoding.RawEncoder,
        )

    def sign(
        self,
        message: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> SignedMessage:
        """
        Sign a message using this key.

        :param message: [:class:`bytes`] The data to be signed.
        :param encoder: A class that is used to encode the signed message.
        :rtype: :class:`~nacl.signing.SignedMessage`
        """
        raw_signed = nacl.bindings.crypto_sign(message, self._signing_key)

        crypto_sign_BYTES = nacl.bindings.crypto_sign_BYTES
        signature = encoder.encode(raw_signed[:crypto_sign_BYTES])
        message = encoder.encode(raw_signed[crypto_sign_BYTES:])
        signed = encoder.encode(raw_signed)

        return SignedMessage._from_parts(signature, message, signed)

    def prehashed_signer(self) -> PrehashedSigner:
        """
        Create a branchable streaming Ed25519ph signer bound to this key.

        Feed the message with :meth:`PrehashedSigner.update`, branch the
        shared prefix with :meth:`PrehashedSigner.branch` and complete each
        branch with :meth:`PrehashedSigner.sign`.  Every produced
        signature is a standard RFC 8032 Ed25519ph signature over the
        branch's complete message.

        :rtype: :class:`PrehashedSigner`
        """
        return PrehashedSigner(self)

    #: Alias for :meth:`prehashed_signer`.
    streaming_prehashed_signer = prehashed_signer

    #: Alias for :meth:`prehashed_signer`.
    ed25519ph_signer = prehashed_signer

    #: Alias for :meth:`prehashed_signer`.
    prehash_signer = prehashed_signer

    #: Alias for :meth:`prehashed_signer`.
    sign_prehashed_stream = prehashed_signer

    def sign_prehashed(self, message: bytes) -> bytes:
        """
        Sign ``message`` with Ed25519ph (RFC 8032 pre-hashed Ed25519) and
        return the detached 64-byte signature.

        The result is byte-identical to the low-level
        :func:`nacl.bindings.crypto_sign_ed25519ph_final_create` flow and
        to the RFC 8032 Ed25519ph test vectors.  For streaming input or
        shared-prefix branching use :meth:`prehashed_signer`.

        :param message: The complete message to sign.
        :return: The raw 64-byte Ed25519ph signature.
        :rtype: bytes
        """
        signer = self.prehashed_signer()
        signer.update(message)
        return signer.sign()

    def to_curve25519_private_key(self) -> _Curve25519_PrivateKey:
        """
        Converts a :class:`~nacl.signing.SigningKey` to a
        :class:`~nacl.public.PrivateKey`

        :rtype: :class:`~nacl.public.PrivateKey`
        """
        sk = self._signing_key
        raw_private = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(sk)
        return _Curve25519_PrivateKey(raw_private)


# ---------------------------------------------------------------------------
# Branchable streaming Ed25519ph (RFC 8032 pre-hashed Ed25519)
# ---------------------------------------------------------------------------


def _coerce_prehash_data(data: object) -> bytes:
    """
    Validate streaming input and copy it into plain ``bytes``.

    Validation and copying happen before the underlying libsodium hash
    state is touched, so input that is rejected (for example a ``str``)
    never modifies the progress already accepted.
    """
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise exc.TypeError(
        "Pre-hash data must be bytes-like (bytes, bytearray or memoryview), "
        f"not {type(data).__name__}"
    )


def _signing_key_bytes(signing_key: SigningKey | bytes) -> bytes:
    """Return the 64-byte Ed25519 secret key for a key or seed."""
    if isinstance(signing_key, SigningKey):
        return signing_key._signing_key
    if len(signing_key) == nacl.bindings.crypto_sign_SECRETKEYBYTES:
        return signing_key
    if len(signing_key) == nacl.bindings.crypto_sign_SEEDBYTES:
        _pk, secret_key = nacl.bindings.crypto_sign_seed_keypair(signing_key)
        return secret_key
    raise exc.TypeError(
        "signing_key must be a nacl.signing.SigningKey or a "
        f"{nacl.bindings.crypto_sign_SEEDBYTES}-byte seed / "
        f"{nacl.bindings.crypto_sign_SECRETKEYBYTES}-byte secret key"
    )


def _verify_key_bytes(verify_key: VerifyKey | bytes) -> bytes:
    """Return the 32-byte Ed25519 public key for a key object or bytes."""
    if isinstance(verify_key, VerifyKey):
        return verify_key._key
    if len(verify_key) == nacl.bindings.crypto_sign_PUBLICKEYBYTES:
        return verify_key
    raise exc.TypeError(
        "verify_key must be a nacl.signing.VerifyKey or a "
        f"{nacl.bindings.crypto_sign_PUBLICKEYBYTES}-byte public key"
    )


class PrehashedContext:
    """
    Branchable streaming progress for Ed25519ph signatures.

    A context accumulates the message bytes fed through :meth:`update`,
    using the same SHA-512 pre-hash state as the low-level
    :func:`nacl.bindings.crypto_sign_ed25519ph_*` entry points.  Before
    completion, :meth:`branch` (or :meth:`copy`) returns an independent
    context that inherits every byte accepted so far; the parent keeps
    advancing on its own.  Each branch may then append its own suffix and
    complete with :meth:`sign` (passing any :class:`SigningKey`) or
    :meth:`verify` (passing any :class:`VerifyKey`).

    The progress itself is key-agnostic: sharing a prefix only reuses the
    SHA-512 computation.  The Ed25519ph domain separation and the
    key-dependent operations run at completion time, so each result
    corresponds to its own complete message and signer; shared progress
    never links two different messages into an authentication relation.

    Every context has an explicit completion state: after :meth:`sign` or
    :meth:`verify` runs the context is :attr:`finalized` and cannot be
    updated, branched or completed again.  Branching copies the state, so
    completing one branch does not finalize the parent or any sibling
    branch.

    Callers that want a key bound for the whole branch tree can use
    :class:`PrehashedSigner` / :class:`PrehashedVerifier`, or the
    :meth:`SigningKey.prehashed_signer` /
    :meth:`VerifyKey.prehashed_verifier` factories.
    """

    __slots__ = ("_finalized", "_state")

    def __init__(self) -> None:
        self._state = nacl.bindings.crypto_sign_ed25519ph_state()
        self._finalized = False

    @property
    def finalized(self) -> bool:
        """``True`` once the context has been completed by sign or verify."""
        return self._finalized

    @property
    def is_finalized(self) -> bool:
        """Alias for :attr:`finalized`."""
        return self._finalized

    def _ensure_active(self, action: str) -> None:
        if self._finalized:
            raise exc.RuntimeError(
                f"This {self.__class__.__name__} has already completed; "
                f"cannot {action} a finalized context. Branch before "
                "completing, or start a new context."
            )

    def update(self, data: bytes | bytearray | memoryview) -> None:
        """
        Append ``data`` to the message accumulated in this context.

        :param data: The next chunk of the message (``bytes``,
            ``bytearray`` or ``memoryview``).
        :raises ~nacl.exceptions.TypeError: if ``data`` is not bytes-like.
        """
        self._ensure_active("update")
        payload = _coerce_prehash_data(data)
        nacl.bindings.crypto_sign_ed25519ph_update(self._state, payload)

    def branch(self) -> PrehashedContext:
        """
        Create an independent branch inheriting the accepted progress.

        The branch's hash state is byte-for-byte identical to this
        context's at call time.  Updates and completion on either context
        are independent afterwards, and this (parent) context remains
        active and usable.

        :rtype: :class:`PrehashedContext`
        """
        self._ensure_active("branch")
        child = self.__class__.__new__(self.__class__)
        child._state = self._state.copy()
        child._finalized = False
        return child

    def copy(self) -> PrehashedContext:
        """Return an independent copy of this context (alias of :meth:`branch`)."""
        return self.branch()

    def fork(self) -> PrehashedContext:
        """Alias for :meth:`branch`."""
        return self.branch()

    def clone(self) -> PrehashedContext:
        """Alias for :meth:`branch`."""
        return self.branch()

    def __copy__(self) -> PrehashedContext:
        return self.branch()

    def __deepcopy__(self, memo: object) -> PrehashedContext:
        return self.branch()

    def sign(self, signing_key: SigningKey | bytes) -> bytes:
        """
        Finalize the accumulated pre-hash and create an Ed25519ph signature.

        :param signing_key: The :class:`SigningKey` of the signer, or a
            raw 64-byte Ed25519 secret key / 32-byte seed.
        :return: The 64-byte Ed25519ph detached signature, byte-identical
            to :func:`nacl.bindings.crypto_sign_ed25519ph_final_create`
            over the complete streamed message.
        :raises ~nacl.exceptions.RuntimeError: if the context is already
            finalized.
        """
        self._ensure_active("sign")
        secret_key = _signing_key_bytes(signing_key)
        try:
            signature = nacl.bindings.crypto_sign_ed25519ph_final_create(
                self._state, secret_key
            )
        finally:
            # The libsodium finalization consumes the hash state; mark the
            # context completed even if the library call reported failure.
            self._finalized = True
        return signature

    def verify(self, signature: bytes, verify_key: VerifyKey | bytes) -> bool:
        """
        Finalize the accumulated pre-hash and verify an Ed25519ph signature.

        :param signature: The 64-byte Ed25519ph signature for the complete
            message accumulated in this context.
        :param verify_key: The :class:`VerifyKey` of the expected signer,
            or a raw 32-byte Ed25519 public key.
        :return: ``True`` when the signature is valid.
        :raises ~nacl.exceptions.BadSignatureError: if the signature does
            not match the complete message or key.
        :raises ~nacl.exceptions.TypeError: if ``signature`` is not bytes.
        :raises ~nacl.exceptions.ValueError: if ``signature`` has the wrong
            length.
        """
        self._ensure_active("verify")
        public_key = _verify_key_bytes(verify_key)
        if not isinstance(signature, bytes):
            raise exc.TypeError(
                "Verification signature must be created from "
                f"{nacl.bindings.crypto_sign_BYTES} bytes"
            )
        if len(signature) != nacl.bindings.crypto_sign_BYTES:
            raise exc.ValueError(
                "The signature must be exactly "
                f"{nacl.bindings.crypto_sign_BYTES} bytes long"
            )
        try:
            return nacl.bindings.crypto_sign_ed25519ph_final_verify(
                self._state, signature, public_key
            )
        finally:
            self._finalized = True


class PrehashedSigner(PrehashedContext):
    """
    Key-bound, branchable streaming Ed25519ph signer.

    Instances are normally created with
    :meth:`SigningKey.prehashed_signer`; the signing key is fixed for the
    whole branch tree.  :meth:`branch` inherits both the accepted message
    progress and the bound signer, and :meth:`sign` needs no key argument.

    For a key-agnostic shared prefix that different branches may complete
    with different signers, use :class:`PrehashedContext` directly.
    """

    __slots__ = ("_key",)

    def __init__(self, signing_key: SigningKey | None = None) -> None:
        if signing_key is not None and not isinstance(signing_key, SigningKey):
            raise exc.TypeError(
                "PrehashedSigner must be created from a "
                "nacl.signing.SigningKey"
            )
        super().__init__()
        self._key = signing_key

    def branch(self) -> PrehashedSigner:
        """Create an independent branch inheriting progress and this key."""
        self._ensure_active("branch")
        child = PrehashedSigner.__new__(PrehashedSigner)
        child._state = self._state.copy()
        child._finalized = False
        child._key = self._key
        return child

    def sign(self, signing_key: SigningKey | bytes | None = None) -> bytes:
        """Sign the complete accumulated message with the bound or given key."""
        key = signing_key if signing_key is not None else self._key
        if key is None:
            raise exc.TypeError(
                "A SigningKey must be provided to sign this context"
            )
        return super().sign(key)

    def finalize(self) -> bytes:
        """Alias for :meth:`sign`."""
        return self.sign()


class PrehashedVerifier(PrehashedContext):
    """
    Key-bound, branchable streaming Ed25519ph verifier.

    Instances are normally created with
    :meth:`VerifyKey.prehashed_verifier`.  :meth:`branch` inherits the
    accepted message progress and the bound public key; :meth:`verify`
    takes only the signature.
    """

    __slots__ = ("_key",)

    def __init__(self, verify_key: VerifyKey | None = None) -> None:
        if verify_key is not None and not isinstance(verify_key, VerifyKey):
            raise exc.TypeError(
                "PrehashedVerifier must be created from a "
                "nacl.signing.VerifyKey"
            )
        super().__init__()
        self._key = verify_key

    def branch(self) -> PrehashedVerifier:
        """Create an independent branch inheriting progress and this key."""
        self._ensure_active("branch")
        child = PrehashedVerifier.__new__(PrehashedVerifier)
        child._state = self._state.copy()
        child._finalized = False
        child._key = self._key
        return child

    def verify(
        self,
        signature: bytes,
        verify_key: VerifyKey | bytes | None = None,
    ) -> bool:
        """Verify ``signature`` against the complete accumulated message."""
        key = verify_key if verify_key is not None else self._key
        if key is None:
            raise exc.TypeError(
                "A VerifyKey must be provided to verify this context"
            )
        return super().verify(signature, key)

    def finalize(self, signature: bytes) -> bool:
        """Alias for :meth:`verify`."""
        return self.verify(signature)


def sign_prehashed(signing_key: SigningKey, message: bytes) -> bytes:
    """
    One-shot Ed25519ph detached signing.

    :param signing_key: The :class:`SigningKey` of the signer.
    :param message: The complete message to sign.
    :return: The 64-byte Ed25519ph signature.
    """
    return signing_key.sign_prehashed(message)


def verify_prehashed(
    verify_key: VerifyKey, message: bytes, signature: bytes
) -> bool:
    """
    One-shot Ed25519ph verification.

    :param verify_key: The :class:`VerifyKey` of the expected signer.
    :param message: The complete message whose pre-hash was signed.
    :param signature: The 64-byte Ed25519ph signature.
    :return: ``True`` when the signature is valid.
    :raises ~nacl.exceptions.BadSignatureError: if verification fails.
    """
    return verify_key.verify_prehashed(message, signature)


# ---------------------------------------------------------------------------
# Alternative names for the branchable streaming pre-hash API, provided so
# the feature is discoverable under the vocabulary used by callers.
# ---------------------------------------------------------------------------
PrehashedSigningContext = PrehashedSigner
PrehashedVerificationContext = PrehashedVerifier
PrehashSigner = PrehashedSigner
PrehashVerifier = PrehashedVerifier
StreamingSigner = PrehashedSigner
StreamingVerifier = PrehashedVerifier
PrehashedStreamSigner = PrehashedSigner
PrehashedStreamVerifier = PrehashedVerifier
StreamingPrehashedSigner = PrehashedSigner
StreamingPrehashedVerifier = PrehashedVerifier
StreamingPrehashSigner = PrehashedSigner
StreamingPrehashVerifier = PrehashedVerifier
Ed25519phSigner = PrehashedSigner
Ed25519phVerifier = PrehashedVerifier
PrehashContext = PrehashedContext
PrehashedState = PrehashedContext
PrehashState = PrehashedContext
StreamingPrehashContext = PrehashedContext
StreamingPrehashSigningContext = PrehashedSigner
PrehashSigningContext = PrehashedSigner
PrehashedStreamingSigner = PrehashedSigner
PrehashedStreamingVerifier = PrehashedVerifier
Ed25519PrehashContext = PrehashedContext
Ed25519phContext = PrehashedContext
SigningContext = PrehashedSigner
VerificationContext = PrehashedVerifier
