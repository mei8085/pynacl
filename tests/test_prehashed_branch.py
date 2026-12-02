# Copyright 2026 Donald Stufft and individual contributors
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
Tests for branchable streaming Ed25519ph (pre-hashed Ed25519) signing.

The shared-prefix branching workflow is the feature under test: several
messages share a long prefix, the accumulated pre-hash progress is kept in
a context that can be forked into independent branches, and every branch
completes its own signature or verification over its own complete message.
"""

from __future__ import annotations

import copy
import os
import random
from binascii import unhexlify

import pytest

import nacl.bindings as c
from nacl.exceptions import BadSignatureError
from nacl.exceptions import RuntimeError as NaclRuntimeError
from nacl.signing import (
    PrehashedContext,
    PrehashedSigner,
    PrehashedVerifier,
    SigningKey,
    VerifyKey,
    sign_prehashed,
    verify_prehashed,
)

# RFC 8032 section 7.3 test vector for Ed25519ph (message "abc").
RFC8032PH_SEED = unhexlify(
    b"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
)
RFC8032PH_PK = unhexlify(
    b"ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
)
RFC8032PH_MSG = b"abc"
RFC8032PH_SIG = unhexlify(
    b"98a70222f0b8121aa9d30f813d683f80"
    b"9e462b469c7ff87639499bb94e6dae41"
    b"31f85042463c2a355a2003d062adf5aa"
    b"a10b8c61e636062aaad11c2a26083406"
)


def low_level_ph_sign(message: bytes, secret_key: bytes) -> bytes:
    state = c.crypto_sign_ed25519ph_state()
    c.crypto_sign_ed25519ph_update(state, message)
    return c.crypto_sign_ed25519ph_final_create(state, secret_key)


def low_level_ph_verify(message: bytes, signature: bytes, pk: bytes) -> bool:
    state = c.crypto_sign_ed25519ph_state()
    c.crypto_sign_ed25519ph_update(state, message)
    return c.crypto_sign_ed25519ph_final_verify(state, signature, pk)


@pytest.fixture
def signing_key() -> SigningKey:
    return SigningKey(RFC8032PH_SEED)


@pytest.fixture
def verify_key(signing_key: SigningKey) -> VerifyKey:
    return signing_key.verify_key


class TestStandardPrehashSemantics:
    """The new high-level entry points keep standard Ed25519ph bytes."""

    def test_rfc8032_vector_one_shot(self, signing_key: SigningKey):
        assert signing_key.sign_prehashed(RFC8032PH_MSG) == RFC8032PH_SIG
        assert sign_prehashed(signing_key, RFC8032PH_MSG) == RFC8032PH_SIG

    def test_rfc8032_vector_verify(self, verify_key: VerifyKey):
        assert (
            verify_key.verify_prehashed(RFC8032PH_MSG, RFC8032PH_SIG) is True
        )
        assert (
            verify_prehashed(verify_key, RFC8032PH_MSG, RFC8032PH_SIG) is True
        )
        assert low_level_ph_verify(
            RFC8032PH_MSG, RFC8032PH_SIG, bytes(verify_key)
        )

    @pytest.mark.parametrize("chunk_size", [1, 3, 7, 64, 1000])
    def test_streaming_matches_one_shot_and_binding(
        self, signing_key: SigningKey, chunk_size: int
    ):
        rng = random.Random(716)
        message = rng.randbytes(4096)
        expected = low_level_ph_sign(message, signing_key._signing_key)

        signer = signing_key.prehashed_signer()
        for start in range(0, len(message), chunk_size):
            signer.update(message[start : start + chunk_size])
        assert signer.sign() == expected
        assert signing_key.sign_prehashed(message) == expected

    def test_bytes_like_inputs(self, signing_key: SigningKey):
        message = b"stream-bytes-like-input"
        expected = signing_key.sign_prehashed(message)

        for chunk in (bytearray(message), memoryview(message)):
            ctx = PrehashedSigner(signing_key)
            ctx.update(chunk)
            assert ctx.sign() == expected

    def test_empty_message(self, signing_key: SigningKey):
        assert signing_key.sign_prehashed(b"") == low_level_ph_sign(
            b"", signing_key._signing_key
        )
        verifier = signing_key.verify_key.prehashed_verifier()
        verifier.update(b"")
        assert verifier.verify(signing_key.sign_prehashed(b"")) is True

    def test_ph_signature_is_not_plain_ed25519(self, signing_key: SigningKey):
        # The existing plain entry point keeps its own byte semantics.
        plain_signed = signing_key.sign(RFC8032PH_MSG)
        assert plain_signed.signature != RFC8032PH_SIG
        assert signing_key.verify_key.verify(plain_signed) == RFC8032PH_MSG

        # An Ed25519ph signature must not authenticate under plain verify.
        with pytest.raises(BadSignatureError):
            signing_key.verify_key.verify(RFC8032PH_MSG, RFC8032PH_SIG)

    def test_tampered_message_and_signature_rejected(
        self, verify_key: VerifyKey
    ):
        with pytest.raises(BadSignatureError):
            verify_key.verify_prehashed(b"abcx", RFC8032PH_SIG)

        flipped = RFC8032PH_SIG[:-1] + bytes([RFC8032PH_SIG[-1] ^ 0x01])
        with pytest.raises(BadSignatureError):
            verify_key.verify_prehashed(RFC8032PH_MSG, flipped)

    def test_wrong_signer_rejected(self):
        key_a = SigningKey.generate()
        key_b = SigningKey.generate()
        signature = key_a.sign_prehashed(b"shared-prefix-message")
        with pytest.raises(BadSignatureError):
            key_b.verify_key.verify_prehashed(
                b"shared-prefix-message", signature
            )
        assert key_a.verify_key.verify_prehashed(
            b"shared-prefix-message", signature
        )


class TestBranching:
    """Shared prefix progress is inherited and branches stay independent."""

    @pytest.fixture
    def prefix(self) -> bytes:
        # Long shared prefix, split into several accepted chunks.
        return b"shared-communication-prefix-" + b"\xab" * 4096

    def test_branches_produce_signatures_for_their_full_messages(
        self, signing_key: SigningKey, prefix: bytes
    ):
        parent = PrehashedContext()
        parent.update(prefix[:100])
        parent.update(prefix[100:2000])
        parent.update(prefix[2000:])

        suffixes = [b"message-one", b"message-two", b"message-three"]
        branches = [parent.branch() for _ in suffixes]
        for branch, suffix in zip(branches, suffixes):
            branch.update(suffix)

        signatures = [branch.sign(signing_key) for branch in branches]

        for suffix, signature in zip(suffixes, signatures):
            full = prefix + suffix
            assert signature == low_level_ph_sign(
                full, signing_key._signing_key
            )
            assert low_level_ph_verify(
                full, signature, bytes(signing_key.verify_key)
            )

    def test_branch_verification_workflow(
        self, verify_key: VerifyKey, prefix: bytes
    ):
        signer_key = SigningKey(RFC8032PH_SEED)
        parent_sign = signer_key.prehashed_signer()
        parent_sign.update(prefix)

        parent_verify = verify_key.prehashed_verifier()
        parent_verify.update(prefix)

        for suffix in (b"alpha", b"beta"):
            sign_branch = parent_sign.branch()
            sign_branch.update(suffix)
            signature = sign_branch.sign()

            verify_branch = parent_verify.branch()
            verify_branch.update(suffix)
            assert verify_branch.verify(signature) is True

            # The signature of one complete message must not verify the
            # other branch's complete message.
            other = parent_verify.branch()
            other.update(b"beta" if suffix == b"alpha" else b"alpha")
            with pytest.raises(BadSignatureError):
                other.verify(signature)

    def test_branches_do_not_affect_each_other_or_parent(
        self, signing_key: SigningKey, prefix: bytes
    ):
        parent = PrehashedContext()
        parent.update(prefix)

        branch_a = parent.branch()
        branch_b = parent.branch()
        branch_a.update(b"a")
        branch_a.sign(signing_key)  # completes branch_a only

        # branch_b and the parent never saw branch_a's suffix/finalization.
        assert branch_a.finalized is True
        assert branch_b.finalized is False
        assert parent.finalized is False

        branch_b.update(b"b")
        assert branch_b.sign(signing_key) == low_level_ph_sign(
            prefix + b"b", signing_key._signing_key
        )

        parent.update(b"parent-tail")

        # A fresh branch taken after the parent advanced inherits the
        # advanced prefix, not the earlier one.
        late_branch = parent.branch()
        late_branch.update(b"late")
        assert late_branch.sign(signing_key) == low_level_ph_sign(
            prefix + b"parent-tail" + b"late", signing_key._signing_key
        )

        # The parent itself can still complete with its own full message.
        assert parent.sign(signing_key) == low_level_ph_sign(
            prefix + b"parent-tail", signing_key._signing_key
        )

    def test_nested_branches(self, signing_key: SigningKey):
        root = PrehashedContext()
        root.update(b"root-prefix/")
        middle = root.branch()
        middle.update(b"middle/")
        leaf_a = middle.branch()
        leaf_b = middle.branch()
        leaf_a.update(b"leaf-a")
        leaf_b.update(b"leaf-b")

        assert leaf_a.sign(signing_key) == low_level_ph_sign(
            b"root-prefix/middle/leaf-a", signing_key._signing_key
        )
        assert leaf_b.sign(signing_key) == low_level_ph_sign(
            b"root-prefix/middle/leaf-b", signing_key._signing_key
        )
        # The root never received the middle suffix.
        assert root.sign(signing_key) == low_level_ph_sign(
            b"root-prefix/", signing_key._signing_key
        )

    def test_different_signers_per_key_free_branch(self, prefix: bytes):
        key_a = SigningKey.generate()
        key_b = SigningKey.generate()

        progress = PrehashedContext()
        progress.update(prefix)

        branch_a = progress.branch()
        branch_a.update(b"signer-a-message")
        sig_a = branch_a.sign(key_a)

        branch_b = progress.branch()
        branch_b.update(b"signer-b-message")
        sig_b = branch_b.sign(key_b)

        assert key_a.verify_key.verify_prehashed(
            prefix + b"signer-a-message", sig_a
        )
        assert key_b.verify_key.verify_prehashed(
            prefix + b"signer-b-message", sig_b
        )
        with pytest.raises(BadSignatureError):
            key_a.verify_key.verify_prehashed(
                prefix + b"signer-b-message", sig_b
            )

    def test_key_bound_context_branch_preserves_key(
        self, signing_key: SigningKey, verify_key: VerifyKey, prefix: bytes
    ):
        signer = PrehashedSigner(signing_key)
        signer.update(prefix)
        branch = signer.branch()
        assert isinstance(branch, PrehashedSigner)
        branch.update(b"bound")
        signature = branch.sign()
        assert signature == low_level_ph_sign(
            prefix + b"bound", signing_key._signing_key
        )

        verifier = PrehashedVerifier(verify_key)
        verifier.update(prefix)
        vbranch = verifier.branch()
        assert isinstance(vbranch, PrehashedVerifier)
        vbranch.update(b"bound")
        assert vbranch.verify(signature) is True

    def test_key_supplied_at_completion_for_unbound_context(
        self, signing_key: SigningKey, verify_key: VerifyKey
    ):
        # Key-bound classes may also be constructed without a key and have
        # the key passed when completing; branches inherit the (un)bound
        # state and can complete with an explicit key.
        signer = PrehashedSigner()
        signer.update(b"late-binding")
        branch = signer.branch()
        branch.update(b"-message")
        signature = branch.sign(signing_key)
        assert signature == low_level_ph_sign(
            b"late-binding-message", signing_key._signing_key
        )
        with pytest.raises(TypeError):
            PrehashedSigner().sign()

        verifier = PrehashedVerifier()
        verifier.update(b"late-binding-message")
        assert verifier.verify(signature, verify_key) is True
        with pytest.raises(TypeError):
            PrehashedVerifier().verify(RFC8032PH_SIG)

        # Wrong constructor argument types are rejected.
        with pytest.raises(TypeError):
            PrehashedSigner("not a key")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            PrehashedVerifier(123)  # type: ignore[arg-type]

    def test_branch_via_copy_aliases(self, signing_key: SigningKey):
        ctx = PrehashedContext()
        ctx.update(b"prefix-")
        for fork_factory in (ctx.branch, ctx.copy, ctx.fork, ctx.clone):
            branch = fork_factory()
            branch.update(b"suffix")
            # Every alias yields an independent context with the prefix.
            assert branch.sign(signing_key) == low_level_ph_sign(
                b"prefix-suffix", signing_key._signing_key
            )
            assert ctx.finalized is False

        assert copy.copy(ctx).sign(signing_key) == low_level_ph_sign(
            b"prefix-", signing_key._signing_key
        )
        assert copy.deepcopy(ctx).sign(signing_key) == low_level_ph_sign(
            b"prefix-", signing_key._signing_key
        )


class TestCompletionState:
    """Contexts expose a clear terminal completion state."""

    def test_initial_state_not_finalized(self):
        ctx = PrehashedContext()
        assert ctx.finalized is False
        assert ctx.is_finalized is False

        signer = PrehashedSigner(SigningKey.generate())
        assert signer.finalized is False

        verifier = PrehashedVerifier(SigningKey.generate().verify_key)
        assert verifier.finalized is False

    def test_signing_is_terminal(self, signing_key: SigningKey):
        ctx = signing_key.prehashed_signer()
        ctx.update(RFC8032PH_MSG)
        signature = ctx.sign()
        assert signature == RFC8032PH_SIG
        assert ctx.finalized is True

        with pytest.raises(NaclRuntimeError):
            ctx.update(b"more")
        with pytest.raises(NaclRuntimeError):
            ctx.sign()
        with pytest.raises(NaclRuntimeError):
            ctx.branch()

    def test_successful_verification_is_terminal(self, verify_key: VerifyKey):
        ctx = verify_key.prehashed_verifier()
        ctx.update(RFC8032PH_MSG)
        assert ctx.verify(RFC8032PH_SIG) is True
        assert ctx.finalized is True

        with pytest.raises(NaclRuntimeError):
            ctx.update(b"more")
        with pytest.raises(NaclRuntimeError):
            ctx.verify(RFC8032PH_SIG)
        with pytest.raises(NaclRuntimeError):
            ctx.branch()

    def test_failed_verification_is_terminal_but_input_validation_is_not(
        self, verify_key: VerifyKey
    ):
        # A structurally invalid signature is rejected before the hash
        # state is consumed, so progress remains valid.
        ctx = verify_key.prehashed_verifier()
        ctx.update(RFC8032PH_MSG)
        with pytest.raises(ValueError):
            ctx.verify(b"too-short")
        assert ctx.finalized is False
        with pytest.raises(TypeError):
            ctx.verify("not-bytes")  # type: ignore[arg-type]
        assert ctx.finalized is False

        # A well-formed but wrong signature runs the cryptographic check;
        # the context reaches its completed state and surfaces the error.
        with pytest.raises(BadSignatureError):
            ctx.verify(b"\x00" * c.crypto_sign_BYTES)
        assert ctx.finalized is True

    def test_branching_a_finalized_context_rejected(
        self, signing_key: SigningKey
    ):
        ctx = PrehashedContext()
        ctx.update(b"x")
        ctx.sign(signing_key)
        with pytest.raises(NaclRuntimeError):
            ctx.branch()
        with pytest.raises(NaclRuntimeError):
            ctx.copy()


class TestRejectedInputAtomicity:
    """Rejected input must not alter the still-valid accumulated progress."""

    def test_invalid_update_type_leaves_progress_intact(
        self, signing_key: SigningKey
    ):
        ctx = PrehashedContext()
        ctx.update(b"accepted-prefix")
        with pytest.raises(TypeError):
            ctx.update("not bytes")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ctx.update(123)  # type: ignore[arg-type]
        assert ctx.finalized is False

        ctx.update(b"-accepted-suffix")
        assert ctx.sign(signing_key) == low_level_ph_sign(
            b"accepted-prefix-accepted-suffix", signing_key._signing_key
        )

    def test_binding_update_rejects_non_bytes_without_mutation(
        self, signing_key: SigningKey
    ):
        state = c.crypto_sign_ed25519ph_state()
        c.crypto_sign_ed25519ph_update(state, b"prefix")
        with pytest.raises(TypeError):
            c.crypto_sign_ed25519ph_update(state, "str")  # type: ignore[arg-type]
        signature = c.crypto_sign_ed25519ph_final_create(
            state, signing_key._signing_key
        )
        assert signature == low_level_ph_sign(
            b"prefix", signing_key._signing_key
        )

    def test_rejected_branch_input_does_not_change_parent(
        self, signing_key: SigningKey
    ):
        parent = PrehashedContext()
        parent.update(b"parent-prefix")
        branch = parent.branch()
        with pytest.raises(TypeError):
            branch.update(None)  # type: ignore[arg-type]
        branch.update(b"branch-ok")
        assert branch.sign(signing_key) == low_level_ph_sign(
            b"parent-prefixbranch-ok", signing_key._signing_key
        )
        # The parent's accepted progress is exactly the prefix.
        assert parent.sign(signing_key) == low_level_ph_sign(
            b"parent-prefix", signing_key._signing_key
        )


class TestStateCopyBinding:
    """The low-level ed25519ph state supports independent copies."""

    def test_state_copy_matches_branching_semantics(self):
        state = c.crypto_sign_ed25519ph_state()
        c.crypto_sign_ed25519ph_update(state, b"ab")

        cloned = state.copy()
        assert isinstance(cloned, c.crypto_sign_ed25519ph_state)
        c.crypto_sign_ed25519ph_update(cloned, b"c")
        assert (
            c.crypto_sign_ed25519ph_final_create(
                cloned, RFC8032PH_SEED + RFC8032PH_PK
            )
            == RFC8032PH_SIG
        )

        # The original state is unaffected by the clone's update/finalize.
        c.crypto_sign_ed25519ph_update(state, b"c")
        assert (
            c.crypto_sign_ed25519ph_final_create(
                state, RFC8032PH_SEED + RFC8032PH_PK
            )
            == RFC8032PH_SIG
        )

    def test_state_branch_and_copy_protocols(self):
        state = c.crypto_sign_ed25519ph_state()
        c.crypto_sign_ed25519ph_update(state, b"abc")

        via_branch = state.branch()
        via_fork = state.fork()
        via_clone = state.clone()
        via_copy_module = c.crypto_sign_ed25519ph_state_copy(state)
        via_copy = copy.copy(state)
        via_deepcopy = copy.deepcopy(state)

        # Every copy holds the full "abc" progress and finalizes to the
        # RFC 8032 vector signature.
        sk = RFC8032PH_SEED + RFC8032PH_PK
        for cloned in (
            via_branch,
            via_fork,
            via_clone,
            via_copy_module,
            via_copy,
            via_deepcopy,
        ):
            assert (
                c.crypto_sign_ed25519ph_final_create(cloned, sk)
                == RFC8032PH_SIG
            )

        with pytest.raises(TypeError):
            c.crypto_sign_ed25519ph_state_copy(b"not a state")  # type: ignore[arg-type]

    def test_copy_does_not_alias_buffer(self):
        state = c.crypto_sign_ed25519ph_state()
        cloned = state.copy()
        assert cloned.state is not state.state
        assert bytes(cloned.state) == bytes(state.state)


class TestEndToEndCommunicationScenario:
    """
    Simulate the motivating scenario: many messages share a long prefix;
    the signer preserves progress once, then branches per recipient message.
    """

    def test_many_messages_shared_prefix(self):
        rng = random.Random(20261202)
        key = SigningKey(os.urandom(32))
        prefix = rng.randbytes(8192) + b"\n--- common header ---\n"

        # Preserve the processed prefix once.
        progress = PrehashedContext()
        for i in range(0, len(prefix), 512):
            progress.update(prefix[i : i + 512])

        messages = [
            prefix + f"message {i}: payload-".encode() + rng.randbytes(64)
            for i in range(12)
        ]

        signatures = []
        for message in messages:
            branch = progress.branch()
            branch.update(message[len(prefix) :])
            signatures.append(branch.sign(key))

        # The shared progress context is still available for more branches.
        assert progress.finalized is False

        for message, signature in zip(messages, signatures):
            assert key.verify_key.verify_prehashed(message, signature) is True
            assert signature == low_level_ph_sign(message, key._signing_key)

        # No signature verifies against a different message in the batch.
        for i, message in enumerate(messages):
            for j, signature in enumerate(signatures):
                if i == j:
                    continue
                with pytest.raises(BadSignatureError):
                    key.verify_key.verify_prehashed(message, signature)
