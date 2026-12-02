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
"""
Versioned, scheme-identified message envelopes.

The ciphertexts produced by :class:`nacl.secret.SecretBox` and
:class:`nacl.public.Box` do not declare which message format (or
cryptosystem) they belong to, so an application which receives messages
from different schemes over a single channel cannot reliably dispatch
them.  This module defines a small envelope format which prefixes every
message with a magic marker, a format version and a scheme identifier::

    magic(4) || version(1) || scheme(1) || nonce || ciphertext

The header is public, so a receiver can read the version and scheme
before choosing a key, but it is also *authenticated*: the same header
bytes are prepended to the plaintext before encryption, and verified
after decryption.  A successful decryption therefore proves that the
public envelope information and the recovered plaintext were produced
together, as one authenticated message, and the scheme reported to the
caller is the scheme the sender actually used.

Legacy (unwrapped) messages are only accepted when the caller
explicitly passes ``allow_legacy=True``; they are reported with
``version == 0``.  A message which carries the envelope magic but is
malformed or uses an unsupported version or scheme is always rejected,
whether or not legacy messages are allowed.
"""

from __future__ import annotations

import enum
from typing import TYPE_CHECKING, Callable, NamedTuple

import nacl.bindings
from nacl import encoding
from nacl import exceptions as exc

if TYPE_CHECKING:
    from nacl.public import Box
    from nacl.secret import SecretBox

__all__ = [
    "ENVELOPE_VERSION",
    "DecryptedMessage",
    "Scheme",
    "decrypt",
    "encrypt",
    "is_envelope",
    "seal",
    "unseal",
]


class Scheme(enum.IntEnum):
    """
    Identifiers for the cryptographic schemes an envelope can carry.
    """

    SECRET_BOX = 1
    BOX = 2


#: The envelope format version emitted by, and accepted by, this module.
ENVELOPE_VERSION: int = 1

#: Version reported for legacy (unwrapped) messages.
LEGACY_VERSION: int = 0

_MAGIC: bytes = b"\x89NCL"
_VERSION_OFFSET: int = len(_MAGIC)
_SCHEME_OFFSET: int = len(_MAGIC) + 1
_HEADER_SIZE: int = len(_MAGIC) + 2


class DecryptedMessage(NamedTuple):
    """
    The result of successfully decrypting a message.

    .. attribute:: plaintext

        The decrypted message.

    .. attribute:: scheme

        The :class:`Scheme` the message was encrypted with.  For
        envelopes this is the authenticated scheme declared by the
        sender; for legacy messages it is the scheme of the box the
        caller decrypted with.

    .. attribute:: version

        The envelope format version, or ``0`` for a legacy message
        accepted via ``allow_legacy=True``.
    """

    plaintext: bytes
    scheme: Scheme
    version: int


def _header(scheme: Scheme) -> bytes:
    return _MAGIC + bytes((ENVELOPE_VERSION, int(scheme)))


def is_envelope(message: bytes) -> bool:
    """
    Returns ``True`` if ``message`` carries the envelope magic marker.

    Note this only detects the marker; it does not validate the rest of
    the header.
    """
    return bytes(message[:_VERSION_OFFSET]) == _MAGIC


def seal(
    scheme: Scheme,
    plaintext: bytes,
    encrypt: Callable[[bytes], bytes],
) -> bytes:
    """
    Wraps ``plaintext`` in a versioned envelope for ``scheme``.

    :param scheme: The :class:`Scheme` of the cryptosystem used
    :param plaintext: The message to wrap
    :param encrypt: A callable which encrypts the payload it is given
        and returns the combined ``nonce || ciphertext``
    :rtype: bytes
    """
    scheme = Scheme(scheme)
    header = _header(scheme)
    # The header is prepended to the plaintext before encryption, binding
    # the public envelope information into the authenticated message.
    return header + encrypt(header + plaintext)


def unseal(
    message: bytes,
    decrypt: Callable[[bytes], bytes],
    *,
    expected_scheme: Scheme,
    allow_legacy: bool = False,
) -> DecryptedMessage:
    """
    Removes the envelope from ``message`` and decrypts it.

    :param message: The received message (envelope, or a legacy combined
        ``nonce || ciphertext`` when ``allow_legacy`` is true)
    :param decrypt: A callable which decrypts a combined
        ``nonce || ciphertext`` and returns the plaintext
    :param expected_scheme: The :class:`Scheme` of the cryptosystem the
        caller decrypts with; an envelope declaring any other scheme is
        rejected
    :param allow_legacy: Whether to accept legacy messages which do not
        carry an envelope header
    :rtype: :class:`DecryptedMessage`
    :raises nacl.exceptions.ValueError: if the message is not an
        envelope and legacy messages are not allowed, or if the envelope
        is truncated, has an unsupported version, declares an unknown or
        unexpected scheme
    :raises nacl.exceptions.CryptoError: if decryption or verification
        of the authenticated header fails
    """
    expected_scheme = Scheme(expected_scheme)

    if is_envelope(message):
        if len(message) < _HEADER_SIZE:
            raise exc.ValueError("Truncated envelope header")

        version = message[_VERSION_OFFSET]
        if version != ENVELOPE_VERSION:
            raise exc.ValueError(f"Unsupported envelope version: {version:#x}")

        try:
            scheme = Scheme(message[_SCHEME_OFFSET])
        except ValueError:
            raise exc.ValueError(
                f"Unknown envelope scheme: {message[_SCHEME_OFFSET]:#x}"
            ) from None

        if scheme != expected_scheme:
            raise exc.ValueError(
                f"Envelope declares scheme {scheme.name}, "
                f"but {expected_scheme.name} was expected"
            )

        header = bytes(message[:_HEADER_SIZE])
        payload = decrypt(message[_HEADER_SIZE:])

        # Verify the authenticated copy of the header matches the public
        # one, proving they belong to the same message.
        if len(payload) < _HEADER_SIZE or not nacl.bindings.sodium_memcmp(
            payload[:_HEADER_SIZE], header
        ):
            raise exc.CryptoError(
                "Envelope header does not match the authenticated message"
            )

        return DecryptedMessage(payload[_HEADER_SIZE:], scheme, version)

    if not allow_legacy:
        raise exc.ValueError(
            "Message is not a versioned envelope; pass allow_legacy=True "
            "to accept legacy unwrapped messages"
        )

    return DecryptedMessage(decrypt(message), expected_scheme, LEGACY_VERSION)


def _scheme_for_box(
    box: SecretBox | Box,
) -> Scheme:
    # Imported lazily so this module can be imported by nacl.secret and
    # nacl.public without a circular import.
    from nacl.public import Box
    from nacl.secret import SecretBox

    if isinstance(box, SecretBox):
        return Scheme.SECRET_BOX
    if isinstance(box, Box):
        return Scheme.BOX
    raise exc.TypeError(
        "box must be a nacl.secret.SecretBox or a nacl.public.Box"
    )


def encrypt(
    box: SecretBox | Box,
    plaintext: bytes,
    nonce: bytes | None = None,
    encoder: encoding.Encoder = encoding.RawEncoder,
) -> bytes:
    """
    Encrypts ``plaintext`` with ``box`` (a
    :class:`nacl.secret.SecretBox` or a :class:`nacl.public.Box`) and
    returns it wrapped in a versioned, scheme-identified envelope.

    :param box: The box to encrypt with
    :param plaintext: The plaintext message to encrypt
    :param nonce: The nonce to use in the encryption (randomly generated
        if omitted)
    :param encoder: The encoder used to encode the envelope
    :rtype: bytes
    """
    _scheme_for_box(box)
    return box.encrypt_envelope(plaintext, nonce=nonce, encoder=encoder)


def decrypt(
    message: bytes,
    box: SecretBox | Box,
    *,
    allow_legacy: bool = False,
    encoder: encoding.Encoder = encoding.RawEncoder,
) -> DecryptedMessage:
    """
    Decrypts a received ``message`` with ``box`` (a
    :class:`nacl.secret.SecretBox` or a :class:`nacl.public.Box`),
    providing a single receiving entry point for messages produced by
    either scheme.

    The returned :class:`DecryptedMessage` carries the authenticated
    scheme attribution and the original plaintext.  Legacy messages are
    only accepted when ``allow_legacy`` is true.

    :param message: The received message
    :param box: The box to decrypt with; its scheme must match the
        scheme declared by the envelope
    :param allow_legacy: Whether to accept legacy messages which do not
        carry an envelope header
    :param encoder: The encoder used to decode the message
    :rtype: :class:`DecryptedMessage`
    """
    _scheme_for_box(box)
    return box.decrypt_envelope(
        message, encoder=encoder, allow_legacy=allow_legacy
    )
