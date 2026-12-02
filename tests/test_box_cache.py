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

import threading

import pytest

from nacl import bindings, public
from nacl.public import Box, BoxNegotiationCache, PrivateKey, PublicKey
from nacl.utils import random

NONCE = b"\x01" * Box.NONCE_SIZE


@pytest.fixture
def negotiation_counter(monkeypatch):
    """Count calls to the low-level beforenm negotiation."""
    original = bindings.crypto_box_beforenm
    calls = []

    def counting_beforenm(pk, sk):
        calls.append((bytes(pk), bytes(sk)))
        return original(pk, sk)

    monkeypatch.setattr(bindings, "crypto_box_beforenm", counting_beforenm)
    return calls, original


def _keypair(seed_byte: int) -> PrivateKey:
    return PrivateKey.from_seed(bytes([seed_byte]) * PrivateKey.SEED_SIZE)


# ---------------------------------------------------------------------------
# Basic reuse and cryptographic compatibility
# ---------------------------------------------------------------------------


def test_cache_box_matches_direct_box_and_interoperates():
    alice = _keypair(1)
    bob = _keypair(2)
    cache = BoxNegotiationCache()

    cached_box = cache.box(alice, bob.public_key)
    direct_box = Box(alice, bob.public_key)

    assert isinstance(cached_box, Box)
    assert cached_box.shared_key() == direct_box.shared_key()
    assert bytes(cached_box) == bytes(direct_box)

    message = b"cache interoperability"
    ciphertext = cached_box.encrypt(message, nonce=NONCE)

    # The peer's ordinary Box decrypts what the cached Box produced
    # (the EncryptedMessage carries the nonce alongside the ciphertext).
    assert Box(bob, alice.public_key).decrypt(ciphertext) == message

    # And a cached Box decrypts ciphertext produced by an ordinary Box.
    peer_ciphertext = Box(bob, alice.public_key).encrypt(message, nonce=NONCE)
    assert cached_box.decrypt(peer_ciphertext) == message


def test_hit_reuses_negotiation_result(negotiation_counter):
    calls, original = negotiation_counter
    alice = _keypair(10)
    bob = _keypair(20)
    expected = original(bytes(bob.public_key), bytes(alice))

    cache = BoxNegotiationCache(maxsize=8)

    first = cache.box(alice, bob.public_key)
    second = cache.box(alice, bob.public_key)

    assert len(calls) == 1
    assert first.shared_key() == expected
    assert second.shared_key() == expected
    assert cache.hits == 1
    assert cache.misses == 1

    # Equal key material wrapped in fresh key objects still hits.
    alice_copy = PrivateKey(bytes(alice))
    bob_pub_copy = PublicKey(bytes(bob.public_key))
    third = cache.box(alice_copy, bob_pub_copy)

    assert len(calls) == 1
    assert third.shared_key() == expected
    assert cache.hits == 2


def test_shared_key_accessor_reuses_entry(negotiation_counter):
    calls, _ = negotiation_counter
    alice = _keypair(3)
    bob = _keypair(4)
    cache = BoxNegotiationCache(4)

    key1 = cache.shared_key(alice, bob.public_key)
    key2 = cache.get_shared_key(alice, bob.public_key)
    assert key1 == key2
    assert len(calls) == 1
    assert cache.contains(alice, bob.public_key) is True


def test_entries_are_owned_by_local_and_peer_identity():
    alice = _keypair(1)
    bob = _keypair(2)
    carol = _keypair(3)
    cache = BoxNegotiationCache(16)

    cache.box(alice, bob.public_key)
    cache.box(alice, carol.public_key)
    # Direction matters for ownership: (local=bob, peer=alice) is a
    # distinct entry from (local=alice, peer=bob), even though the
    # negotiated shared secret is cryptographically symmetric.
    cache.box(bob, alice.public_key)

    assert len(cache) == 3
    assert cache.size() == 3
    assert len(cache) == cache.stats()["size"]

    assert cache.shared_key(alice, bob.public_key) == cache.shared_key(
        bob, alice.public_key
    )
    assert cache.shared_key(alice, carol.public_key) != cache.shared_key(
        alice, bob.public_key
    )


def test_raw_bytes_keys_are_accepted():
    alice = _keypair(5)
    bob = _keypair(6)
    cache = BoxNegotiationCache(4)

    box_from_bytes = cache.box(bytes(alice), bytes(bob.public_key))
    box_from_objects = cache.box(alice, bob.public_key)

    assert box_from_bytes.shared_key() == box_from_objects.shared_key()
    assert len(cache) == 1


# ---------------------------------------------------------------------------
# Bounded capacity and predictable LRU eviction
# ---------------------------------------------------------------------------


def test_lru_eviction_is_predictable_and_recency_aware():
    locals_ = [_keypair(i) for i in range(5)]
    peers = [_keypair(10 + i) for i in range(4)]
    cache = BoxNegotiationCache(maxsize=2)

    cache.box(locals_[0], peers[0].public_key)  # A: [A]
    cache.box(locals_[1], peers[1].public_key)  # B: [A, B]
    cache.box(locals_[0], peers[0].public_key)  # touch A: [B, A]
    cache.box(locals_[2], peers[2].public_key)  # C evicts B: [A, C]

    assert len(cache) == 2
    assert cache.evictions == 1

    misses_before = cache.misses
    # A was recently used and must still be cached.
    key_a = cache.shared_key(locals_[0], peers[0].public_key)
    assert key_a == Box(locals_[0], peers[0].public_key).shared_key()
    assert cache.misses == misses_before

    # B was the LRU victim: accessing it is a miss and re-inserts it,
    # evicting C (which is now least recently used after the A touch).
    key_b = cache.shared_key(locals_[1], peers[1].public_key)
    assert key_b == Box(locals_[1], peers[1].public_key).shared_key()
    assert cache.misses == misses_before + 1
    assert cache.evictions == 2
    assert len(cache) == 2


def test_capacity_one_evicts_every_new_entry():
    alice = _keypair(21)
    bob = _keypair(22)
    carol = _keypair(23)
    dave = _keypair(24)
    cache = BoxNegotiationCache(maxsize=1)

    cache.box(alice, bob.public_key)
    assert len(cache) == 1
    cache.box(carol, dave.public_key)
    assert len(cache) == 1
    assert cache.evictions == 1

    misses = cache.misses
    cache.shared_key(alice, bob.public_key)
    assert cache.misses == misses + 1
    assert cache.evictions == 2


def test_zero_capacity_disables_retention():
    alice = _keypair(31)
    bob = _keypair(32)
    cache = BoxNegotiationCache(maxsize=0)

    first = cache.box(alice, bob.public_key)
    second = cache.box(alice, bob.public_key)
    assert first.shared_key() == second.shared_key()
    assert len(cache) == 0
    assert cache.misses == 2


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"maxsize": 3}, 3),
        ({"capacity": 4}, 4),
        ({"max_entries": 5}, 5),
        ({"max_size": 6}, 6),
        ({"size": 7}, 7),
    ],
)
def test_capacity_configuration_aliases(kwargs, expected):
    cache = BoxNegotiationCache(**kwargs)
    assert cache.maxsize == expected


def test_default_capacity_is_bounded():
    cache = BoxNegotiationCache()
    assert cache.maxsize == BoxNegotiationCache.DEFAULT_MAXSIZE
    assert cache.maxsize == public.DEFAULT_BOX_CACHE_MAXSIZE
    assert cache.maxsize > 0


@pytest.mark.parametrize("bad", [-1, -1024])
def test_invalid_negative_capacity_raises_value_error(bad):
    with pytest.raises(ValueError):
        BoxNegotiationCache(bad)


@pytest.mark.parametrize("bad", ["128", 1.5, object()])
def test_invalid_capacity_type_raises_type_error(bad):
    with pytest.raises(TypeError):
        BoxNegotiationCache(bad)


# ---------------------------------------------------------------------------
# Revocation and removal
# ---------------------------------------------------------------------------


def test_revoke_removes_all_entries_of_one_local_identity():
    alice = _keypair(41)
    carol = _keypair(42)
    erin = _keypair(43)
    bob = _keypair(44)
    dave = _keypair(45)
    cache = BoxNegotiationCache(32)

    cache.box(alice, bob.public_key)
    cache.box(alice, dave.public_key)
    cache.box(carol, bob.public_key)
    cache.box(erin, bob.public_key)

    assert cache.revoke(alice) == 2
    assert len(cache) == 2
    assert cache.contains(alice, bob.public_key) is False
    assert cache.contains(alice, dave.public_key) is False
    # Other local identities' entries survive.
    assert cache.contains(carol, bob.public_key) is True
    assert cache.contains(erin, bob.public_key) is True

    # Revocation by the local public key and by raw key bytes also works.
    assert cache.revoke(carol.public_key) == 1
    assert len(cache) == 1
    assert cache.revoke(bytes(erin)) == 1
    assert len(cache) == 0


def test_revoke_unknown_identity_removes_nothing():
    alice = _keypair(51)
    bob = _keypair(52)
    stranger = _keypair(53)
    cache = BoxNegotiationCache(8)
    cache.box(alice, bob.public_key)

    assert cache.revoke(stranger) == 0
    assert cache.revoke(stranger.public_key) == 0
    assert len(cache) == 1
    assert (
        cache.box(alice, bob.public_key).shared_key()
        == Box(alice, bob.public_key).shared_key()
    )


def test_revoke_then_new_request_negotiates_from_current_state(
    negotiation_counter,
):
    calls, _ = negotiation_counter
    alice = _keypair(61)
    bob = _keypair(62)
    cache = BoxNegotiationCache(8)

    cache.box(alice, bob.public_key)
    assert len(calls) == 1

    assert cache.revoke(alice) == 1
    assert len(calls) == 1  # revocation itself never negotiates

    cache.box(alice, bob.public_key)
    assert len(calls) == 2  # post-revocation request is a fresh negotiation

    # The freshly negotiated entry is now a hit again.
    cache.box(alice, bob.public_key)
    assert len(calls) == 2


def test_remove_single_pair_and_clear():
    alice = _keypair(71)
    bob = _keypair(72)
    carol = _keypair(73)
    cache = BoxNegotiationCache(8)

    cache.box(alice, bob.public_key)
    cache.box(alice, carol.public_key)

    assert cache.remove(alice, bob.public_key) is True
    assert cache.remove(alice, bob.public_key) is False
    assert len(cache) == 1
    assert cache.contains(alice, carol.public_key) is True

    cache.clear()
    assert len(cache) == 0
    # The clear aliases return None and are safe on an empty cache.
    cache.clear()
    cache.revoke_all()


def test_mapping_style_access():
    alice = _keypair(81)
    bob = _keypair(82)
    cache = BoxNegotiationCache(8)
    cache.box(alice, bob.public_key)

    assert (alice, bob.public_key) in cache
    assert cache[(alice, bob.public_key)].shared_key() == cache.shared_key(
        alice, bob.public_key
    )

    with pytest.raises(KeyError):
        cache["not", "a", "pair"]  # type: ignore[index]


# ---------------------------------------------------------------------------
# Failure isolation and lifecycle of delivered objects
# ---------------------------------------------------------------------------


def test_failed_negotiation_leaves_other_entries_untouched():
    alice = _keypair(91)
    bob = _keypair(92)
    carol = _keypair(93)
    cache = BoxNegotiationCache(8)

    good_box = cache.box(alice, bob.public_key)

    with pytest.raises(ValueError):
        cache.box(alice, b"too-short-public-key")

    assert len(cache) == 1
    assert cache.box(alice, bob.public_key).shared_key() == (
        good_box.shared_key()
    )

    # Other pairs can still be established and cached.
    cache.box(carol, bob.public_key)
    assert len(cache) == 2


def test_negotiation_error_does_not_insert_entry_or_touch_others(monkeypatch):
    original = bindings.crypto_box_beforenm
    victim_local = _keypair(101)
    good_local = _keypair(102)
    peer = _keypair(103)

    def flaky_beforenm(pk, sk):
        if bytes(sk) == bytes(victim_local):
            raise RuntimeError("simulated negotiation failure")
        return original(pk, sk)

    monkeypatch.setattr(bindings, "crypto_box_beforenm", flaky_beforenm)

    cache = BoxNegotiationCache(8)
    good = cache.box(good_local, peer.public_key)

    with pytest.raises(RuntimeError, match="simulated negotiation failure"):
        cache.box(victim_local, peer.public_key)

    assert len(cache) == 1
    assert cache.contains(victim_local, peer.public_key) is False
    assert cache.box(good_local, peer.public_key).shared_key() == (
        good.shared_key()
    )


def test_delivered_box_survives_capacity_eviction():
    alice = _keypair(111)
    bob = _keypair(112)
    cache = BoxNegotiationCache(maxsize=1)

    delivered = cache.box(alice, bob.public_key)
    message = b"the delivered box keeps working after eviction"
    ciphertext = delivered.encrypt(message)

    # Fill the single slot with unrelated pairs, evicting (alice, bob).
    for seed in range(120, 123):
        cache.box(_keypair(seed), _keypair(seed + 10).public_key)

    assert len(cache) == 1
    assert cache.contains(alice, bob.public_key) is False

    # The delivered Box is unaffected and still round-trips.
    assert delivered.decrypt(ciphertext) == message
    assert Box(bob, alice.public_key).decrypt(ciphertext) == message


def test_delivered_box_survives_revocation_and_clear():
    alice = _keypair(131)
    bob = _keypair(132)
    cache = BoxNegotiationCache(8)

    delivered = cache.box(alice, bob.public_key)
    message = b"revocation cannot break delivered objects"
    ciphertext = delivered.encrypt(message)

    assert cache.revoke(alice) == 1
    assert delivered.decrypt(ciphertext) == message
    assert Box(bob, alice.public_key).decrypt(ciphertext) == message

    # A second delivery after re-establishment survives clear().
    redelivered = cache.box(alice, bob.public_key)
    message2 = b"clear cannot break delivered objects"
    ciphertext2 = redelivered.encrypt(message2)

    cache.clear()
    assert len(cache) == 0
    assert redelivered.decrypt(ciphertext2) == message2


def test_wrong_key_types_raise_type_error():
    alice = _keypair(141)
    bob = _keypair(142)
    cache = BoxNegotiationCache(8)

    with pytest.raises(TypeError):
        cache.box("not-a-key", bob.public_key)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cache.box(alice, 12345)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        cache.revoke(12345)  # type: ignore[arg-type]
    # A PublicKey cannot be the local (secret) identity.
    with pytest.raises(TypeError):
        cache.shared_key(bob.public_key, alice.public_key)


# ---------------------------------------------------------------------------
# Instance isolation and API aliases
# ---------------------------------------------------------------------------


def test_cache_instances_have_independent_state_and_scope():
    alice = _keypair(151)
    bob = _keypair(152)
    cache_a = BoxNegotiationCache(4)
    cache_b = BoxNegotiationCache(4)

    key_a = cache_a.shared_key(alice, bob.public_key)
    key_b = cache_b.shared_key(alice, bob.public_key)

    # Cryptographic result is deterministic and identical...
    assert key_a == key_b == Box(alice, bob.public_key).shared_key()
    # ...but the caches hold independent entries.
    assert len(cache_a) == len(cache_b) == 1

    assert cache_a.revoke(alice) == 1
    assert len(cache_a) == 0
    assert len(cache_b) == 1
    assert cache_b.contains(alice, bob.public_key) is True

    box_b = cache_b.box(alice, bob.public_key)
    ciphertext = box_b.encrypt(b"isolated")
    assert box_b.decrypt(ciphertext) == b"isolated"


@pytest.mark.parametrize(
    "name",
    [
        "BoxNegotiationCache",
        "NegotiationCache",
        "BoxCache",
        "BoxKeyCache",
        "SharedKeyCache",
    ],
)
def test_public_module_aliases_resolve_to_same_class(name):
    assert getattr(public, name) is BoxNegotiationCache
    assert getattr(public, name)(maxsize=1).maxsize == 1


def test_cache_module_and_top_level_exports():
    import nacl
    import nacl.box_cache as box_cache_module
    import nacl.cache as cache_module

    assert cache_module.BoxNegotiationCache is BoxNegotiationCache
    assert cache_module.BoxCache is BoxNegotiationCache
    assert box_cache_module.BoxCache is BoxNegotiationCache
    assert nacl.BoxCache is BoxNegotiationCache
    assert nacl.NegotiationCache is BoxNegotiationCache

    with pytest.raises(AttributeError):
        nacl.definitely_not_a_nacl_attribute  # noqa: B018


def test_capacity_attribute_aliases_and_revoke_all():
    cache = BoxNegotiationCache(maxsize=3)
    assert cache.maxsize == 3
    assert cache.capacity == 3
    assert cache.max_entries == 3
    assert cache.max_size == 3
    assert cache.maxlen == 3

    alice = _keypair(171)
    bob = _keypair(172)
    carol = _keypair(173)
    cache.box(alice, bob.public_key)
    cache.box(carol, bob.public_key)
    assert len(cache) == 2

    # revoke() with no identity revokes every entry.
    assert cache.revoke() == 2
    assert len(cache) == 0
    assert cache.revoke() == 0


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_concurrent_same_pair_negotiates_once(negotiation_counter):
    calls, original = negotiation_counter
    alice = _keypair(161)
    bob = _keypair(162)
    expected = original(bytes(bob.public_key), bytes(alice))

    cache = BoxNegotiationCache(8)
    barrier = threading.Barrier(16)
    results = []
    errors = []

    def worker():
        try:
            barrier.wait()
            box = cache.box(alice, bob.public_key)
            results.append(box.shared_key())
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors
    assert all(key == expected for key in results)
    assert len(results) == 16
    # Exactly one negotiation: the first critical section inserts the
    # entry; every other thread observes the hit.
    assert len(calls) == 1


def test_concurrent_establishment_and_revocation_stay_consistent():
    locals_ = [_keypair(200 + i) for i in range(4)]
    peers = [_keypair(210 + i) for i in range(4)]
    cache = BoxNegotiationCache(maxsize=64)
    errors = []

    def establish(worker_id: int) -> None:
        try:
            for iteration in range(150):
                local = locals_[(worker_id + iteration) % len(locals_)]
                peer = peers[(worker_id * 3 + iteration) % len(peers)]
                box = cache.box(local, peer.public_key)
                message = f"worker-{worker_id}-{iteration}".encode()
                ciphertext = box.encrypt(message)
                assert box.decrypt(ciphertext) == message
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    def revoke_loop() -> None:
        try:
            for iteration in range(200):
                cache.revoke(locals_[iteration % len(locals_)])
                # Exercise single-pair removal and clear-ish churn too.
                if iteration % 17 == 0:
                    cache.remove(
                        locals_[iteration % len(locals_)],
                        peers[iteration % len(peers)].public_key,
                    )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=establish, args=(i,)) for i in range(6)]
    revoker = threading.Thread(target=revoke_loop)

    for thread in threads:
        thread.start()
    revoker.start()
    for thread in threads:
        thread.join(timeout=60)
    revoker.join(timeout=60)

    assert not errors, errors

    # The cache is still usable after the revocation storm; a fresh request
    # is served according to the current (post-revocation) state and every
    # delivered box remains cryptographically functional.
    final_box = cache.box(locals_[0], peers[0].public_key)
    final_ciphertext = final_box.encrypt(b"after-storm")
    assert final_box.decrypt(final_ciphertext) == b"after-storm"

    # Revoking again after all threads joined is synchronous and complete.
    removed = cache.revoke(locals_[0])
    assert removed >= 0
    assert cache.contains(locals_[0], peers[0].public_key) is False


def test_concurrent_access_to_delivered_boxes_after_revocation():
    alice = _keypair(221)
    bob = _keypair(222)
    cache = BoxNegotiationCache(8)
    delivered = cache.box(alice, bob.public_key)
    ciphertexts = [
        delivered.encrypt(f"msg-{i}".encode(), nonce=random(Box.NONCE_SIZE))
        for i in range(50)
    ]

    errors = []

    def use_box():
        try:
            for ciphertext in ciphertexts:
                # Each ciphertext carries its own random nonce.
                delivered.decrypt(ciphertext)
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    def revoke_loop():
        try:
            for _ in range(100):
                cache.revoke(alice)
                cache.box(alice, bob.public_key)
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    users = [threading.Thread(target=use_box) for _ in range(4)]
    revoker = threading.Thread(target=revoke_loop)
    for thread in users:
        thread.start()
    revoker.start()
    for thread in users:
        thread.join(timeout=60)
    revoker.join(timeout=60)

    assert not errors, errors
