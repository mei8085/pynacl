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

import pytest

from nacl import envelope
from nacl.encoding import HexEncoder
from nacl.exceptions import CryptoError, TypeError, ValueError
from nacl.public import Box, PrivateKey
from nacl.secret import SecretBox
from nacl.utils import random


@pytest.fixture
def secret_box() -> SecretBox:
    return SecretBox(random(SecretBox.KEY_SIZE))


@pytest.fixture
def box_pair() -> tuple[Box, Box]:
    alice = PrivateKey.generate()
    bob = PrivateKey.generate()
    return Box(alice, bob.public_key), Box(bob, alice.public_key)


def test_secret_box_envelope_roundtrip(secret_box: SecretBox):
    plaintext = b"The quietness of the trees"
    message = secret_box.encrypt_envelope(plaintext)

    decrypted = secret_box.decrypt_envelope(message)

    assert decrypted.plaintext == plaintext
    assert decrypted.scheme == envelope.Scheme.SECRET_BOX
    assert decrypted.version == envelope.ENVELOPE_VERSION


def test_secret_box_envelope_explicit_nonce(secret_box: SecretBox):
    nonce = random(SecretBox.NONCE_SIZE)
    message = secret_box.encrypt_envelope(b"data", nonce=nonce)
    assert secret_box.decrypt_envelope(message).plaintext == b"data"


def test_secret_box_envelope_bad_nonce_size(secret_box: SecretBox):
    with pytest.raises(ValueError):
        secret_box.encrypt_envelope(b"data", nonce=b"too short")


def test_box_envelope_roundtrip(box_pair: tuple[Box, Box]):
    alice_box, bob_box = box_pair
    plaintext = b"messages in both directions"

    to_bob = alice_box.encrypt_envelope(plaintext)
    decrypted = bob_box.decrypt_envelope(to_bob)
    assert decrypted.plaintext == plaintext
    assert decrypted.scheme == envelope.Scheme.BOX
    assert decrypted.version == envelope.ENVELOPE_VERSION

    to_alice = bob_box.encrypt_envelope(plaintext)
    decrypted = alice_box.decrypt_envelope(to_alice)
    assert decrypted.plaintext == plaintext
    assert decrypted.scheme == envelope.Scheme.BOX


def test_envelope_header_layout(secret_box: SecretBox):
    message = secret_box.encrypt_envelope(b"data")

    assert envelope.is_envelope(message)
    assert message[:4] == b"\x89NCL"
    assert message[4] == envelope.ENVELOPE_VERSION
    assert message[5] == envelope.Scheme.SECRET_BOX


def test_is_envelope_negative(secret_box: SecretBox):
    legacy = bytes(secret_box.encrypt(b"data"))
    assert not envelope.is_envelope(legacy)
    assert not envelope.is_envelope(b"")
    assert not envelope.is_envelope(b"\x89NC")


def test_shared_entry_point_dispatch(
    secret_box: SecretBox, box_pair: tuple[Box, Box]
):
    alice_box, bob_box = box_pair

    for box in (secret_box, alice_box):
        message = envelope.encrypt(box, b"hello")
        assert envelope.is_envelope(message)

    decrypted = envelope.decrypt(
        envelope.encrypt(secret_box, b"one"), secret_box
    )
    assert decrypted.plaintext == b"one"
    assert decrypted.scheme == envelope.Scheme.SECRET_BOX

    decrypted = envelope.decrypt(envelope.encrypt(alice_box, b"two"), bob_box)
    assert decrypted.plaintext == b"two"
    assert decrypted.scheme == envelope.Scheme.BOX


def test_shared_entry_point_rejects_other_boxes():
    with pytest.raises(TypeError):
        envelope.encrypt(object(), b"data")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        envelope.decrypt(b"message", object())  # type: ignore[arg-type]


def test_legacy_messages_rejected_by_default(secret_box: SecretBox):
    legacy = bytes(secret_box.encrypt(b"legacy plaintext"))

    with pytest.raises(ValueError):
        secret_box.decrypt_envelope(legacy)
    with pytest.raises(ValueError):
        envelope.decrypt(legacy, secret_box)


def test_legacy_messages_accepted_on_opt_in(
    secret_box: SecretBox, box_pair: tuple[Box, Box]
):
    alice_box, bob_box = box_pair

    legacy_secret = bytes(secret_box.encrypt(b"legacy secret"))
    decrypted = secret_box.decrypt_envelope(legacy_secret, allow_legacy=True)
    assert decrypted.plaintext == b"legacy secret"
    assert decrypted.scheme == envelope.Scheme.SECRET_BOX
    assert decrypted.version == 0

    legacy_box = bytes(alice_box.encrypt(b"legacy box"))
    decrypted = envelope.decrypt(legacy_box, bob_box, allow_legacy=True)
    assert decrypted.plaintext == b"legacy box"
    assert decrypted.scheme == envelope.Scheme.BOX
    assert decrypted.version == 0


def test_rejected_envelopes_stay_rejected(secret_box: SecretBox):
    message = bytearray(secret_box.encrypt_envelope(b"data"))

    # Truncated header
    truncated = bytes(message[:5])
    # Unsupported version
    bad_version = bytes(message[:4]) + b"\x7f" + bytes(message[5:])
    # Unknown scheme
    bad_scheme = bytearray(message)
    bad_scheme[5] = 0x7F

    for rejected in (truncated, bad_version, bytes(bad_scheme)):
        assert envelope.is_envelope(rejected)
        with pytest.raises(ValueError):
            secret_box.decrypt_envelope(rejected)
        # Opting into legacy messages must not rescue a rejected envelope
        with pytest.raises(ValueError):
            secret_box.decrypt_envelope(rejected, allow_legacy=True)


def test_scheme_attribution_is_enforced(
    secret_box: SecretBox, box_pair: tuple[Box, Box]
):
    alice_box, bob_box = box_pair

    secret_message = secret_box.encrypt_envelope(b"data")
    with pytest.raises(ValueError):
        bob_box.decrypt_envelope(secret_message)

    box_message = alice_box.encrypt_envelope(b"data")
    with pytest.raises(ValueError):
        secret_box.decrypt_envelope(box_message)


def test_tampered_ciphertext_rejected(secret_box: SecretBox):
    message = bytearray(secret_box.encrypt_envelope(b"data"))
    message[-1] ^= 0x01
    with pytest.raises(CryptoError):
        secret_box.decrypt_envelope(bytes(message))


def test_tampered_header_rejected(secret_box: SecretBox):
    message = bytearray(secret_box.encrypt_envelope(b"data"))
    # Corrupt the magic: no longer an envelope, and not opted-in legacy
    message[0] ^= 0x01
    with pytest.raises(ValueError):
        secret_box.decrypt_envelope(bytes(message))
    # Even with legacy opt-in, decryption of the corrupted bytes fails
    with pytest.raises(CryptoError):
        secret_box.decrypt_envelope(bytes(message), allow_legacy=True)


def test_public_header_is_authenticated():
    # A forged outer header must not validate against a payload which
    # was authenticated under a different header.
    def dishonest_decrypt(payload: bytes) -> bytes:
        return payload

    message = envelope.seal(
        envelope.Scheme.SECRET_BOX, b"data", lambda pt: b"\x00" * 24 + pt
    )
    forged = (
        b"\x89NCL"
        + bytes((envelope.ENVELOPE_VERSION, envelope.Scheme.BOX))
        + message[6:]
    )

    # The forged public header declares a different scheme than the
    # authenticated inner one: the binding check must fail.
    with pytest.raises(CryptoError):
        envelope.unseal(
            forged,
            dishonest_decrypt,
            expected_scheme=envelope.Scheme.BOX,
        )

    # And if the declared scheme does not match the caller's scheme, the
    # envelope is rejected before decryption is even attempted.
    with pytest.raises(ValueError):
        envelope.unseal(
            forged,
            dishonest_decrypt,
            expected_scheme=envelope.Scheme.SECRET_BOX,
        )

    # Same scheme, but the decrypted payload does not carry the header:
    # the binding check must fail.
    message = envelope.seal(
        envelope.Scheme.SECRET_BOX, b"data", lambda pt: b"\x00" * 24 + pt
    )

    def stripping_decrypt(payload: bytes) -> bytes:
        return payload[24 + 6 :]  # strip nonce and inner header

    with pytest.raises(CryptoError):
        envelope.unseal(
            message,
            stripping_decrypt,
            expected_scheme=envelope.Scheme.SECRET_BOX,
        )


def test_envelope_does_not_decrypt_as_legacy(secret_box: SecretBox):
    # The new format must not be accepted by the pre-existing direct
    # decryption path, and vice versa.
    message = secret_box.encrypt_envelope(b"data")
    with pytest.raises(CryptoError):
        secret_box.decrypt(message)


def test_direct_encrypt_decrypt_unchanged(secret_box: SecretBox):
    plaintext = b"still works as before"
    combined = secret_box.encrypt(plaintext)
    assert secret_box.decrypt(combined) == plaintext
    assert secret_box.decrypt(combined.ciphertext, combined.nonce) == plaintext


def test_envelope_with_encoder(secret_box: SecretBox):
    message = secret_box.encrypt_envelope(b"data", encoder=HexEncoder)
    assert isinstance(message, bytes)
    decrypted = secret_box.decrypt_envelope(message, encoder=HexEncoder)
    assert decrypted.plaintext == b"data"
    assert decrypted.scheme == envelope.Scheme.SECRET_BOX


def test_shared_entry_point_with_encoder(box_pair: tuple[Box, Box]):
    alice_box, bob_box = box_pair
    message = envelope.encrypt(alice_box, b"data", encoder=HexEncoder)
    decrypted = envelope.decrypt(message, bob_box, encoder=HexEncoder)
    assert decrypted.plaintext == b"data"
