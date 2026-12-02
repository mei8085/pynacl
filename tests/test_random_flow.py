# Copyright 2013-2026 Donald Stufft and individual contributors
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
Integration tests tying the randomness entry point
(:func:`nacl.utils.random`) to key generation and message encapsulation.

The public generation contract of each scheme is exercised through a
deterministic local stand-in for the random source, so every generated
identity and every message nonce can be matched to exactly the request
that produced it, while caller-supplied material must pass through
untouched. Expectations are derived independently (straight from the
``nacl.bindings`` primitives), never from "the two values differ"
comparisons that would depend on random collision probabilities.
"""
from __future__ import annotations

import hashlib

import pytest

import nacl.bindings
import nacl.exceptions
import nacl.public
import nacl.secret
import nacl.signing
import nacl.utils
from nacl.public import Box, PrivateKey, PublicKey, SealedBox
from nacl.secret import Aead, SecretBox
from nacl.signing import SigningKey

from .utils import flip_byte


class ScriptedRandom:
    """
    Deterministic local stand-in for :func:`nacl.utils.random`.

    Every call is answered with fresh, distinct material derived from the
    call counter, and every ``(requested size, served material)`` pair is
    recorded, so a test can point at the exact request a key or a nonce
    belongs to. Calls listed in ``corrupt_calls`` are answered with
    malformed (short) material to exercise fail-closed behaviour.
    """

    def __init__(
        self,
        label: bytes = b"pynacl-test-scripted-random",
        corrupt_calls: tuple[int, ...] = (),
    ) -> None:
        self._label = label
        self._corrupt_calls = frozenset(corrupt_calls)
        self.requests: list[tuple[int, bytes]] = []

    def __call__(self, size: int = 32) -> bytes:
        index = len(self.requests)
        if index in self._corrupt_calls:
            material = self._material(index, max(size - 1, 0))
        else:
            material = self._material(index, size)
        self.requests.append((size, material))
        return material

    def _material(self, index: int, size: int) -> bytes:
        return hashlib.shake_256(
            self._label + index.to_bytes(8, "big")
        ).digest(size)

    def served(self, index: int) -> bytes:
        """The material served in answer to the `index`-th request."""
        return self.requests[index][1]


def _box_pair() -> tuple[Box, Box]:
    alice = PrivateKey.from_seed(b"\xa1" * PrivateKey.SEED_SIZE)
    bob = PrivateKey.from_seed(b"\xb0" * PrivateKey.SEED_SIZE)
    return Box(alice, bob.public_key), Box(bob, alice.public_key)


class TestRandomEntryPoint:
    def test_production_random_serves_requested_sizes(self):
        for size in (0, 1, 7, 24, 32, 64):
            material = nacl.utils.random(size)
            assert isinstance(material, bytes)
            assert len(material) == size

    def test_consumers_bind_the_production_entry_point(self):
        # Outside of a redirecting test, every consumer module draws from
        # the shared production source nacl.utils.random.
        assert nacl.public.random is nacl.utils.random
        assert nacl.secret.random is nacl.utils.random
        assert nacl.signing.random is nacl.utils.random


class TestPrivateKeyGeneration:
    def test_generate_consumes_the_random_entry_point(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)

        key = PrivateKey.generate()

        assert len(scripted.requests) == 1
        assert scripted.requests[0][0] == PrivateKey.SIZE
        assert bytes(key) == scripted.served(0)
        # Independent expectation for the public half of the identity.
        expected_public = PublicKey(
            nacl.bindings.crypto_scalarmult_base(scripted.served(0))
        )
        assert key.public_key == expected_public

    def test_successive_identities_belong_to_their_own_requests(
        self, monkeypatch
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)

        first = PrivateKey.generate()
        second = PrivateKey.generate()

        # Each identity is checked against the material of its own
        # request, not merely against the other identity.
        assert bytes(first) == scripted.served(0)
        assert bytes(second) == scripted.served(1)
        assert first.public_key == PublicKey(
            nacl.bindings.crypto_scalarmult_base(scripted.served(0))
        )
        assert second.public_key == PublicKey(
            nacl.bindings.crypto_scalarmult_base(scripted.served(1))
        )
        assert first != second

    def test_from_seed_keeps_the_callers_material(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        seed = b"\x5a" * PrivateKey.SEED_SIZE

        key = PrivateKey.from_seed(seed)

        expected_pk, expected_sk = nacl.bindings.crypto_box_seed_keypair(
            seed
        )
        assert bytes(key) == expected_sk
        assert bytes(key.public_key) == expected_pk
        # Explicit material means the random entry point stays untouched.
        assert scripted.requests == []

    def test_failed_generation_delivers_no_product_and_recovers(
        self, monkeypatch
    ):
        # The first request is answered with malformed (short) material.
        scripted = ScriptedRandom(corrupt_calls=(0,))
        monkeypatch.setattr(nacl.public, "random", scripted)

        with pytest.raises(TypeError):
            PrivateKey.generate()

        # The failed request delivered no key; the next, independent
        # request is served its own well-formed material.
        key = PrivateKey.generate()
        assert len(scripted.requests) == 2
        assert len(scripted.served(1)) == PrivateKey.SIZE
        assert bytes(key) == scripted.served(1)


class TestBoxMessageFlow:
    MESSAGE = b"integration: random entry -> key generation -> boxing"

    def test_generated_nonce_belongs_to_the_request(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        box, peer = _box_pair()

        encrypted = box.encrypt(self.MESSAGE)

        assert len(scripted.requests) == 1
        assert scripted.requests[0][0] == Box.NONCE_SIZE
        assert encrypted.nonce == scripted.served(0)
        combined = bytes(encrypted)
        assert combined == scripted.served(0) + encrypted.ciphertext
        assert peer.decrypt(combined) == self.MESSAGE
        assert (
            peer.decrypt(encrypted.ciphertext, encrypted.nonce)
            == self.MESSAGE
        )

    def test_explicit_nonce_keeps_the_callers_material(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        box, peer = _box_pair()
        nonce = b"\x7f" * Box.NONCE_SIZE

        encrypted = box.encrypt(self.MESSAGE, nonce=nonce)

        assert encrypted.nonce == nonce
        assert bytes(encrypted)[: Box.NONCE_SIZE] == nonce
        assert scripted.requests == []
        assert peer.decrypt(bytes(encrypted)) == self.MESSAGE

    def test_successive_messages_use_their_own_randomness(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        box, peer = _box_pair()

        first = box.encrypt(b"first")
        second = box.encrypt(b"second")

        assert first.nonce == scripted.served(0)
        assert second.nonce == scripted.served(1)
        assert peer.decrypt(bytes(first)) == b"first"
        assert peer.decrypt(bytes(second)) == b"second"

    def test_rejected_nonce_delivers_no_product_and_recovers(
        self, monkeypatch
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        box, peer = _box_pair()

        with pytest.raises(ValueError):
            box.encrypt(self.MESSAGE, nonce=b"too-short")

        # The failed request neither consumed randomness nor produced a
        # ciphertext; the next request is served its own material.
        assert scripted.requests == []
        encrypted = box.encrypt(self.MESSAGE)
        assert encrypted.nonce == scripted.served(0)
        assert peer.decrypt(bytes(encrypted)) == self.MESSAGE

    def test_malformed_random_material_fails_closed(self, monkeypatch):
        scripted = ScriptedRandom(corrupt_calls=(0,))
        monkeypatch.setattr(nacl.public, "random", scripted)
        box, peer = _box_pair()

        with pytest.raises(ValueError):
            box.encrypt(self.MESSAGE)

        encrypted = box.encrypt(self.MESSAGE)
        assert encrypted.nonce == scripted.served(1)
        assert peer.decrypt(bytes(encrypted)) == self.MESSAGE


class TestSecretMessageFlow:
    MESSAGE = b"integration: random entry -> secret-key encapsulation"

    @pytest.fixture(params=["secretbox", "aead"])
    def box_kind(self, request):
        return request.param

    def _make_box(self, box_kind: str):
        if box_kind == "secretbox":
            return SecretBox(b"\x33" * SecretBox.KEY_SIZE)
        return Aead(b"\x44" * Aead.KEY_SIZE)

    def test_generated_nonce_belongs_to_the_request(
        self, monkeypatch, box_kind
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.secret, "random", scripted)
        box = self._make_box(box_kind)

        encrypted = box.encrypt(self.MESSAGE)

        assert len(scripted.requests) == 1
        assert scripted.requests[0][0] == box.NONCE_SIZE
        assert encrypted.nonce == scripted.served(0)
        assert bytes(encrypted) == scripted.served(0) + encrypted.ciphertext
        assert box.decrypt(bytes(encrypted)) == self.MESSAGE

    def test_explicit_nonce_keeps_the_callers_material(
        self, monkeypatch, box_kind
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.secret, "random", scripted)
        box = self._make_box(box_kind)
        nonce = b"\x0e" * box.NONCE_SIZE

        encrypted = box.encrypt(self.MESSAGE, nonce=nonce)

        assert encrypted.nonce == nonce
        assert scripted.requests == []
        assert box.decrypt(bytes(encrypted)) == self.MESSAGE

    def test_rejected_nonce_delivers_no_product_and_recovers(
        self, monkeypatch, box_kind
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.secret, "random", scripted)
        box = self._make_box(box_kind)

        with pytest.raises(ValueError):
            box.encrypt(self.MESSAGE, nonce=b"\x00")

        assert scripted.requests == []
        encrypted = box.encrypt(self.MESSAGE)
        assert encrypted.nonce == scripted.served(0)
        assert box.decrypt(bytes(encrypted)) == self.MESSAGE

    def test_module_standins_are_isolated(self, monkeypatch):
        # Redirecting one consumer's binding leaves the production source
        # and every other consumer's binding untouched.
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.secret, "random", scripted)

        assert nacl.secret.random is scripted
        assert nacl.public.random is nacl.utils.random
        assert nacl.signing.random is nacl.utils.random


class TestSigningKeyGeneration:
    SEED_SIZE = nacl.bindings.crypto_sign_SEEDBYTES

    def test_generate_consumes_the_random_entry_point(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.signing, "random", scripted)

        key = SigningKey.generate()

        assert len(scripted.requests) == 1
        assert scripted.requests[0][0] == self.SEED_SIZE
        assert bytes(key) == scripted.served(0)
        # Independent expectation for the public half of the identity.
        expected_pk, _ = nacl.bindings.crypto_sign_seed_keypair(
            scripted.served(0)
        )
        assert bytes(key.verify_key) == expected_pk

    def test_explicit_seed_keeps_the_callers_material(self, monkeypatch):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.signing, "random", scripted)
        seed = b"\x99" * self.SEED_SIZE

        key = SigningKey(seed)

        assert bytes(key) == seed
        assert scripted.requests == []


class TestSealedBoxFlow:
    RECIPIENT_SEED = b"\xcc" * PrivateKey.SEED_SIZE
    MESSAGE = b"sealed integration message"

    def _recipient(self) -> PrivateKey:
        return PrivateKey.from_seed(self.RECIPIENT_SEED)

    def test_sealed_message_embeds_its_own_ephemeral_identity(self):
        recipient = self._recipient()
        sender_box = SealedBox(recipient.public_key)

        ciphertext = sender_box.encrypt(self.MESSAGE)

        overhead = nacl.bindings.crypto_box_SEALBYTES
        assert len(ciphertext) == overhead + len(self.MESSAGE)
        # The ephemeral identity travels with the very message it sealed:
        # re-derive the whole construction deterministically from the
        # ciphertext itself plus the recipient's key material.
        ephemeral_public = ciphertext[: PublicKey.SIZE]
        boxed = ciphertext[PublicKey.SIZE :]
        nonce = hashlib.blake2b(
            ephemeral_public + bytes(recipient.public_key),
            digest_size=Box.NONCE_SIZE,
        ).digest()
        shared_key = nacl.bindings.crypto_box_beforenm(
            ephemeral_public, bytes(recipient)
        )
        opened = nacl.bindings.crypto_box_open_easy_afternm(
            boxed, nonce, shared_key
        )
        assert opened == self.MESSAGE
        # And the SealedBox round-trip agrees with the manual opening.
        assert SealedBox(recipient).decrypt(ciphertext) == self.MESSAGE

    def test_tampered_sealed_message_delivers_no_product_and_recovers(self):
        recipient = self._recipient()
        sender_box = SealedBox(recipient.public_key)
        ciphertext = sender_box.encrypt(self.MESSAGE)
        tampered = flip_byte(ciphertext, len(ciphertext) - 1)

        with pytest.raises(nacl.exceptions.CryptoError):
            SealedBox(recipient).decrypt(tampered)

        # A later, independent ciphertext still opens on its own terms.
        assert SealedBox(recipient).decrypt(ciphertext) == self.MESSAGE

    def test_public_key_only_sealed_box_cannot_decrypt(self):
        recipient = self._recipient()
        sender_box = SealedBox(recipient.public_key)
        ciphertext = sender_box.encrypt(self.MESSAGE)

        with pytest.raises(TypeError):
            SealedBox(recipient.public_key).decrypt(ciphertext)


class TestProductionRandomPreserved:
    def test_undoing_the_stand_in_restores_production_semantics(
        self, monkeypatch
    ):
        scripted = ScriptedRandom()
        monkeypatch.setattr(nacl.public, "random", scripted)
        PrivateKey.generate()
        assert len(scripted.requests) == 1

        monkeypatch.undo()

        assert nacl.public.random is nacl.utils.random
        key = PrivateKey.generate()
        assert len(bytes(key)) == PrivateKey.SIZE
        # The stand-in saw no further requests: the production source
        # served this generation.
        assert len(scripted.requests) == 1
