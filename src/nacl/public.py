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

import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, ClassVar, Generic, TypeVar

import nacl.bindings
from nacl import encoding
from nacl import exceptions as exc
from nacl.encoding import Encoder
from nacl.utils import EncryptedMessage, StringFixer, random

if TYPE_CHECKING:
    from typing_extensions import Self


class PublicKey(encoding.Encodable, StringFixer):
    """
    The public key counterpart to an Curve25519 :class:`nacl.public.PrivateKey`
    for encrypting messages.

    :param public_key: [:class:`bytes`] Encoded Curve25519 public key
    :param encoder: A class that is able to decode the `public_key`

    :cvar SIZE: The size that the public key is required to be
    """

    SIZE: ClassVar[int] = nacl.bindings.crypto_box_PUBLICKEYBYTES

    def __init__(
        self,
        public_key: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ):
        self._public_key = encoder.decode(public_key)
        if not isinstance(self._public_key, bytes):
            raise exc.TypeError("PublicKey must be created from 32 bytes")

        if len(self._public_key) != self.SIZE:
            raise exc.ValueError(
                f"The public key must be exactly {self.SIZE} bytes long"
            )

    def __bytes__(self) -> bytes:
        return self._public_key

    def __hash__(self) -> int:
        return hash(bytes(self))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return nacl.bindings.sodium_memcmp(bytes(self), bytes(other))

    def __ne__(self, other: object) -> bool:
        return not (self == other)


class PrivateKey(encoding.Encodable, StringFixer):
    """
    Private key for decrypting messages using the Curve25519 algorithm.

    .. warning:: This **must** be protected and remain secret. Anyone who
        knows the value of your :class:`~nacl.public.PrivateKey` can decrypt
        any message encrypted by the corresponding
        :class:`~nacl.public.PublicKey`

    :param private_key: The private key used to decrypt messages
    :param encoder: The encoder class used to decode the given keys

    :cvar SIZE: The size that the private key is required to be
    :cvar SEED_SIZE: The size that the seed used to generate the
                     private key is required to be
    """

    SIZE: ClassVar[int] = nacl.bindings.crypto_box_SECRETKEYBYTES
    SEED_SIZE: ClassVar[int] = nacl.bindings.crypto_box_SEEDBYTES

    def __init__(
        self,
        private_key: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ):
        # Decode the secret_key
        private_key = encoder.decode(private_key)
        # verify the given secret key type and size are correct
        if not (
            isinstance(private_key, bytes) and len(private_key) == self.SIZE
        ):
            raise exc.TypeError(
                f"PrivateKey must be created from a {self.SIZE} bytes long raw secret key"
            )

        raw_public_key = nacl.bindings.crypto_scalarmult_base(private_key)

        self._private_key = private_key
        self.public_key = PublicKey(raw_public_key)

    @classmethod
    def from_seed(
        cls,
        seed: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> PrivateKey:
        """
        Generate a PrivateKey using a deterministic construction
        starting from a caller-provided seed

        .. warning:: The seed **must** be high-entropy; therefore,
            its generator **must** be a cryptographic quality
            random function like, for example, :func:`~nacl.utils.random`.

        .. warning:: The seed **must** be protected and remain secret.
            Anyone who knows the seed is really in possession of
            the corresponding PrivateKey.

        :param seed: The seed used to generate the private key
        :rtype: :class:`~nacl.public.PrivateKey`
        """
        # decode the seed
        seed = encoder.decode(seed)
        # Verify the given seed type and size are correct
        if not (isinstance(seed, bytes) and len(seed) == cls.SEED_SIZE):
            raise exc.TypeError(
                f"PrivateKey seed must be a {cls.SEED_SIZE} bytes long binary sequence"
            )
        # generate a raw key pair from the given seed
        _raw_pk, raw_sk = nacl.bindings.crypto_box_seed_keypair(seed)
        # construct a instance from the raw secret key
        return cls(raw_sk)

    def __bytes__(self) -> bytes:
        return self._private_key

    def __hash__(self) -> int:
        return hash((type(self), bytes(self.public_key)))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, self.__class__):
            return False
        return self.public_key == other.public_key

    def __ne__(self, other: object) -> bool:
        return not (self == other)

    @classmethod
    def generate(cls) -> PrivateKey:
        """
        Generates a random :class:`~nacl.public.PrivateKey` object

        :rtype: :class:`~nacl.public.PrivateKey`
        """
        return cls(random(PrivateKey.SIZE), encoder=encoding.RawEncoder)


class Box(encoding.Encodable, StringFixer):
    """
    The Box class boxes and unboxes messages between a pair of keys

    The ciphertexts generated by :class:`~nacl.public.Box` include a 16
    byte authenticator which is checked as part of the decryption. An invalid
    authenticator will cause the decrypt function to raise an exception. The
    authenticator is not a signature. Once you've decrypted the message you've
    demonstrated the ability to create arbitrary valid message, so messages you
    send are repudiable. For non-repudiable messages, sign them after
    encryption.

    :param private_key: :class:`~nacl.public.PrivateKey` used to encrypt and
        decrypt messages
    :param public_key: :class:`~nacl.public.PublicKey` used to encrypt and
        decrypt messages

    :cvar NONCE_SIZE: The size that the nonce is required to be.
    """

    NONCE_SIZE: ClassVar[int] = nacl.bindings.crypto_box_NONCEBYTES
    _shared_key: bytes

    def __init__(self, private_key: PrivateKey, public_key: PublicKey):
        if not isinstance(private_key, PrivateKey) or not isinstance(
            public_key, PublicKey
        ):
            raise exc.TypeError(
                "Box must be created from a PrivateKey and a PublicKey"
            )
        self._shared_key = nacl.bindings.crypto_box_beforenm(
            public_key.encode(encoder=encoding.RawEncoder),
            private_key.encode(encoder=encoding.RawEncoder),
        )

    def __bytes__(self) -> bytes:
        return self._shared_key

    @classmethod
    def decode(
        cls, encoded: bytes, encoder: Encoder = encoding.RawEncoder
    ) -> Self:
        """
        Alternative constructor. Creates a Box from an existing Box's shared key.
        """
        # Create an empty box
        box: Self = cls.__new__(cls)

        # Assign our decoded value to the shared key of the box
        box._shared_key = encoder.decode(encoded)

        return box

    def encrypt(
        self,
        plaintext: bytes,
        nonce: bytes | None = None,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> EncryptedMessage:
        """
        Encrypts the plaintext message using the given `nonce` (or generates
        one randomly if omitted) and returns the ciphertext encoded with the
        encoder.

        .. warning:: It is **VITALLY** important that the nonce is a nonce,
            i.e. it is a number used only once for any given key. If you fail
            to do this, you compromise the privacy of the messages encrypted.

        :param plaintext: [:class:`bytes`] The plaintext message to encrypt
        :param nonce: [:class:`bytes`] The nonce to use in the encryption
        :param encoder: The encoder to use to encode the ciphertext
        :rtype: [:class:`nacl.utils.EncryptedMessage`]
        """
        if nonce is None:
            nonce = random(self.NONCE_SIZE)

        if len(nonce) != self.NONCE_SIZE:
            raise exc.ValueError(
                f"The nonce must be exactly {self.NONCE_SIZE} bytes long"
            )

        ciphertext = nacl.bindings.crypto_box_easy_afternm(
            plaintext,
            nonce,
            self._shared_key,
        )

        encoded_nonce = encoder.encode(nonce)
        encoded_ciphertext = encoder.encode(ciphertext)

        return EncryptedMessage._from_parts(
            encoded_nonce,
            encoded_ciphertext,
            encoder.encode(nonce + ciphertext),
        )

    def decrypt(
        self,
        ciphertext: bytes,
        nonce: bytes | None = None,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> bytes:
        """
        Decrypts the ciphertext using the `nonce` (explicitly, when passed as a
        parameter or implicitly, when omitted, as part of the ciphertext) and
        returns the plaintext message.

        :param ciphertext: [:class:`bytes`] The encrypted message to decrypt
        :param nonce: [:class:`bytes`] The nonce used when encrypting the
            ciphertext
        :param encoder: The encoder used to decode the ciphertext.
        :rtype: [:class:`bytes`]
        """
        # Decode our ciphertext
        ciphertext = encoder.decode(ciphertext)

        if nonce is None:
            # If we were given the nonce and ciphertext combined, split them.
            nonce = ciphertext[: self.NONCE_SIZE]
            ciphertext = ciphertext[self.NONCE_SIZE :]

        if len(nonce) != self.NONCE_SIZE:
            raise exc.ValueError(
                f"The nonce must be exactly {self.NONCE_SIZE} bytes long"
            )

        plaintext = nacl.bindings.crypto_box_open_easy_afternm(
            ciphertext,
            nonce,
            self._shared_key,
        )

        return plaintext

    def shared_key(self) -> bytes:
        """
        Returns the Curve25519 shared secret, that can then be used as a key in
        other symmetric ciphers.

        .. warning:: It is **VITALLY** important that you use a nonce with your
            symmetric cipher. If you fail to do this, you compromise the
            privacy of the messages encrypted. Ensure that the key length of
            your cipher is 32 bytes.
        :rtype: [:class:`bytes`]
        """

        return self._shared_key


#: Default bound on the number of completed negotiations a cache retains.
DEFAULT_BOX_CACHE_MAXSIZE: int = 128


class BoxNegotiationCache:
    """
    A bounded, caller-owned cache for completed :class:`Box` negotiations.

    Constructing a :class:`Box` derives a 32-byte shared key through
    :func:`nacl.bindings.crypto_box_beforenm`.  A communication program that
    establishes boxes with the same peers repeatedly, using the same local
    key pair, can reuse those completed negotiation results through a cache
    instance that it creates and holds itself.  The cache is never global or
    shared implicitly: every instance has its own entry table and lock, so
    distinct cache instances keep fully independent ranges of secret usage.

    Entry ownership is the ordered pair ``(local identity, peer identity)``.
    The local identity is the caller's :class:`PrivateKey` (its raw secret
    key together with the corresponding public key participate in the key)
    and the peer identity is the correspondent's :class:`PublicKey`.  Two
    key objects carrying identical key material map to the same entry.

    Capacity and eviction are deterministic: entries are kept in
    least-recently-used order.  A hit refreshes the entry's recency and,
    when the number of entries reaches ``maxsize``, inserting a new entry
    evicts the least-recently-used one.  Eviction and :meth:`revoke` only
    drop the cache's reference to the shared key; :class:`Box` objects
    already delivered to callers hold their own key material and keep
    working.

    Concurrency boundaries are explicit: every lookup, insertion, eviction
    and revocation runs under one internal lock, so concurrent
    establishments and revocations are linearizable.  :meth:`revoke`
    returns only after all entries of the named local identity have been
    removed; requests issued afterwards observe the new state and perform a
    fresh negotiation.  A negotiation that raises never inserts an entry,
    so failed establishments leave every other valid entry unchanged.

    :param maxsize: Maximum number of negotiated entries retained.  When the
        cache is full the least-recently-used entry is evicted.  ``0`` means
        no entry is retained (every request negotiates again).  Negative
        values raise :class:`~nacl.exceptions.ValueError` and non-integer
        values raise :class:`~nacl.exceptions.TypeError`.
    :param capacity: Keyword alias for ``maxsize``.
    :param max_entries: Keyword alias for ``maxsize``.
    :param max_size: Keyword alias for ``maxsize``.
    :param size: Keyword alias for ``maxsize``.
    """

    DEFAULT_MAXSIZE: ClassVar[int] = DEFAULT_BOX_CACHE_MAXSIZE

    def __init__(
        self,
        maxsize: int = DEFAULT_BOX_CACHE_MAXSIZE,
        *,
        capacity: int | None = None,
        max_entries: int | None = None,
        max_size: int | None = None,
        size: int | None = None,
    ) -> None:
        for alias_value in (capacity, max_entries, max_size, size):
            if alias_value is not None:
                maxsize = alias_value

        if not isinstance(maxsize, int) or isinstance(maxsize, bool):
            raise exc.TypeError(
                "BoxNegotiationCache maxsize must be an integer number "
                "of entries"
            )
        if maxsize < 0:
            raise exc.ValueError(
                "BoxNegotiationCache maxsize must be non-negative"
            )

        self._maxsize: int = maxsize
        # Key: (local raw secret key, local raw public key, peer raw
        # public key); value: the 32-byte crypto_box_beforenm result.
        self._store: OrderedDict[tuple[bytes, bytes, bytes], bytes] = (
            OrderedDict()
        )
        self._lock = threading.Lock()
        self._hits: int = 0
        self._misses: int = 0
        self._evictions: int = 0

    @property
    def maxsize(self) -> int:
        """The maximum number of entries this cache retains."""
        return self._maxsize

    @property
    def capacity(self) -> int:
        """Alias for :attr:`maxsize`."""
        return self._maxsize

    @property
    def max_entries(self) -> int:
        """Alias for :attr:`maxsize`."""
        return self._maxsize

    @property
    def max_size(self) -> int:
        """Alias for :attr:`maxsize`."""
        return self._maxsize

    @property
    def maxlen(self) -> int:
        """Alias for :attr:`maxsize`."""
        return self._maxsize

    @property
    def hits(self) -> int:
        """Number of lookups that reused a cached negotiation result."""
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        """Number of lookups that had to perform a negotiation."""
        with self._lock:
            return self._misses

    @property
    def evictions(self) -> int:
        """Number of entries removed by capacity-driven LRU eviction."""
        with self._lock:
            return self._evictions

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)

    def __repr__(self) -> str:
        with self._lock:
            return (
                f"<{type(self).__name__} maxsize={self._maxsize} "
                f"size={len(self._store)}>"
            )

    def size(self) -> int:
        """Return the number of entries currently held by the cache."""
        return len(self)

    def stats(self) -> dict[str, int]:
        """
        Return a consistent snapshot of cache usage counters.

        The mapping contains ``size``, ``maxsize``, ``hits``, ``misses``
        and ``evictions``.
        """
        with self._lock:
            return {
                "size": len(self._store),
                "maxsize": self._maxsize,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }

    @staticmethod
    def _local_material(
        local_key: PrivateKey | PublicKey | bytes,
    ) -> tuple[bytes, bytes]:
        if isinstance(local_key, PrivateKey):
            return bytes(local_key), bytes(local_key.public_key)
        if isinstance(local_key, PublicKey):
            raise exc.TypeError(
                "The local identity for a Box negotiation must be a "
                "nacl.public.PrivateKey; a PublicKey identifies the peer"
            )
        if isinstance(local_key, bytes):
            secret_key = local_key
            if len(secret_key) != PrivateKey.SIZE:
                raise exc.ValueError(
                    f"The local private key must be exactly "
                    f"{PrivateKey.SIZE} bytes long"
                )
            local_public = nacl.bindings.crypto_scalarmult_base(secret_key)
            return secret_key, local_public
        raise exc.TypeError(
            "The local key must be a nacl.public.PrivateKey or raw "
            "private key bytes"
        )

    @staticmethod
    def _peer_public(
        peer_key: PrivateKey | PublicKey | bytes,
    ) -> bytes:
        if isinstance(peer_key, PublicKey):
            return bytes(peer_key)
        if isinstance(peer_key, PrivateKey):
            return bytes(peer_key.public_key)
        if isinstance(peer_key, bytes):
            if len(peer_key) != PublicKey.SIZE:
                raise exc.ValueError(
                    f"The peer public key must be exactly "
                    f"{PublicKey.SIZE} bytes long"
                )
            return peer_key
        raise exc.TypeError(
            "The peer identity must be a nacl.public.PublicKey or raw "
            "public key bytes"
        )

    def _cache_key(
        self,
        local_key: PrivateKey | PublicKey | bytes,
        peer_key: PrivateKey | PublicKey | bytes,
    ) -> tuple[bytes, bytes, bytes]:
        local_secret, local_public = self._local_material(local_key)
        peer_public = self._peer_public(peer_key)
        return local_secret, local_public, peer_public

    @staticmethod
    def _key_matches_local(
        cache_key: tuple[bytes, bytes, bytes],
        local_identity: PrivateKey | PublicKey | bytes,
    ) -> bool:
        local_secret, local_public, _peer_public = cache_key
        if isinstance(local_identity, PrivateKey):
            return local_secret == bytes(
                local_identity
            ) and local_public == bytes(local_identity.public_key)
        if isinstance(local_identity, PublicKey):
            return local_public == bytes(local_identity)
        if isinstance(local_identity, bytes):
            # A raw identity may be supplied as either the local secret key
            # or the corresponding local public key.
            return (
                local_secret == local_identity
                or local_public == local_identity
            )
        raise exc.TypeError(
            "A local identity must be a nacl.public.PrivateKey, a "
            "nacl.public.PublicKey, or raw key bytes"
        )

    def contains(
        self,
        local_key: PrivateKey | PublicKey | bytes,
        peer_key: PrivateKey | PublicKey | bytes,
    ) -> bool:
        """Return whether a completed negotiation for the pair is cached."""
        cache_key = self._cache_key(local_key, peer_key)
        with self._lock:
            return cache_key in self._store

    def __contains__(self, item: object) -> bool:
        if isinstance(item, tuple) and len(item) == 2:
            try:
                cache_key = self._cache_key(item[0], item[1])
            except (exc.TypeError, exc.ValueError):
                return False
            with self._lock:
                return cache_key in self._store
        return False

    def shared_key(
        self,
        local_key: PrivateKey | PublicKey | bytes,
        peer_key: PrivateKey | PublicKey | bytes,
    ) -> bytes:
        """
        Return the 32-byte negotiated shared key for ``(local_key,
        peer_key)``.

        On a cache hit the stored result is reused and the entry is marked
        recently used.  On a miss the Curve25519 negotiation is performed
        with :func:`nacl.bindings.crypto_box_beforenm` and the result is
        stored subject to the capacity bound.  If the negotiation raises,
        no entry is added and the exception propagates to the caller.

        :param local_key: The caller's :class:`PrivateKey` (or raw
            32-byte secret key).
        :param peer_key: The peer's :class:`PublicKey` (or raw 32-byte
            public key).
        :return bytes: The shared key, identical to
            ``Box(local_key, peer_key).shared_key()``.
        """
        cache_key = self._cache_key(local_key, peer_key)

        with self._lock:
            cached = self._store.get(cache_key)
            if cached is not None:
                self._store.move_to_end(cache_key)
                self._hits += 1
                return cached

            # Derivation happens inside the critical section so that
            # concurrent requests for the same pair coalesce into a single
            # negotiation and revocation/establishment have a single,
            # linearizable effect boundary.
            negotiated = nacl.bindings.crypto_box_beforenm(
                cache_key[2], cache_key[0]
            )

            self._misses += 1

            if self._maxsize > 0:
                self._store[cache_key] = negotiated
                while len(self._store) > self._maxsize:
                    self._store.popitem(last=False)
                    self._evictions += 1

            return negotiated

    get_shared_key = shared_key
    negotiate_shared_key = shared_key

    def box(
        self,
        local_key: PrivateKey | PublicKey | bytes | tuple[object, ...],
        peer_key: PrivateKey | PublicKey | bytes | None = None,
    ) -> Box:
        """
        Return a ready-to-use :class:`Box` for the given key pair, backed
        by a cached negotiation result whenever one is available.

        The returned object is a normal :class:`Box`: its
        :meth:`~Box.encrypt` and :meth:`~Box.decrypt` methods and its
        :meth:`~Box.shared_key` value are exactly those of
        ``Box(local_key, peer_key)``.  The box owns its shared key, so
        later eviction or revocation of the cache entry does not affect
        it.

        The pair may also be passed as a single ``(local_key, peer_key)``
        tuple, which supports ``cache[(local_key, peer_key)]`` style
        access through :meth:`__getitem__`.

        :param local_key: The caller's :class:`PrivateKey` (or raw
            32-byte secret key), or a ``(local_key, peer_key)`` tuple.
        :param peer_key: The peer's :class:`PublicKey` (or raw 32-byte
            public key).
        :return: A :class:`Box` using the reused or freshly negotiated
            shared key.
        """
        if peer_key is None:
            if isinstance(local_key, tuple) and len(local_key) == 2:
                local_key, peer_key = local_key  # type: ignore[assignment]
            else:
                raise exc.TypeError(
                    "box() requires a local PrivateKey and a peer PublicKey"
                )

        shared = self.shared_key(
            local_key,  # type: ignore[arg-type]
            peer_key,  # type: ignore[arg-type]
        )
        return Box.decode(shared)

    get_box = box
    get = box
    get_or_create = box
    get_or_create_box = box
    create_box = box

    def __getitem__(
        self,
        pair: tuple[
            PrivateKey | PublicKey | bytes,
            PrivateKey | PublicKey | bytes,
        ],
    ) -> Box:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise KeyError(pair)
        return self.box(pair[0], pair[1])

    def revoke(
        self, local_identity: PrivateKey | PublicKey | bytes | None = None
    ) -> int:
        """
        Revoke and remove cached entries belonging to a local identity.

        The identity may be the :class:`PrivateKey` of the local key pair,
        its :class:`PublicKey`, or the corresponding raw 32-byte key.
        Entries for all peers of that local identity are removed; entries
        belonging to other local identities are untouched.  When called
        without an identity, every entry is removed (equivalent to
        :meth:`clear`).

        Revocation is synchronous and atomic with respect to concurrent
        cache operations: when this method returns, no matching entry
        remains, and any later :meth:`box` or :meth:`shared_key` call
        negotiates anew from the current keys.  :class:`Box` objects
        already delivered to callers remain usable.

        :param local_identity: The local identity whose cache entries
            should be revoked; when omitted all entries are revoked.
        :return int: The number of entries removed.
        """
        if local_identity is None:
            with self._lock:
                removed = len(self._store)
                self._store.clear()
            return removed

        # Validate eagerly so that an unsupported identity type is reported
        # even when the cache is currently empty.
        if not isinstance(local_identity, (PrivateKey, PublicKey, bytes)):
            raise exc.TypeError(
                "A local identity must be a nacl.public.PrivateKey, a "
                "nacl.public.PublicKey, or raw key bytes"
            )

        with self._lock:
            victims = [
                cache_key
                for cache_key in self._store
                if self._key_matches_local(cache_key, local_identity)
            ]
            for cache_key in victims:
                del self._store[cache_key]
        return len(victims)

    revoke_identity = revoke
    revoke_local_identity = revoke
    revoke_local_key = revoke
    invalidate = revoke

    def remove(
        self,
        local_key: PrivateKey | PublicKey | bytes,
        peer_key: PrivateKey | PublicKey | bytes,
    ) -> bool:
        """
        Remove the single entry for ``(local_key, peer_key)``.

        :return bool: ``True`` if an entry was present and removed,
            ``False`` otherwise.
        """
        cache_key = self._cache_key(local_key, peer_key)
        with self._lock:
            return self._store.pop(cache_key, None) is not None

    revoke_pair = remove
    delete = remove
    discard = remove

    def clear(self) -> None:
        """Remove every entry from the cache."""
        with self._lock:
            self._store.clear()

    revoke_all = clear
    clear_all = clear
    clear_cache = clear
    reset = clear


#: Discoverability aliases for the caller-owned negotiation cache.
NegotiationCache = BoxNegotiationCache
BoxCache = BoxNegotiationCache
BoxKeyCache = BoxNegotiationCache
SharedKeyCache = BoxNegotiationCache


_Key = TypeVar("_Key", PublicKey, PrivateKey)


class SealedBox(encoding.Encodable, StringFixer, Generic[_Key]):
    """
    The SealedBox class boxes and unboxes messages addressed to
    a specified key-pair by using ephemeral sender's key pairs,
    whose private part will be discarded just after encrypting
    a single plaintext message.

    The ciphertexts generated by :class:`~nacl.public.SecretBox` include
    the public part of the ephemeral key before the :class:`~nacl.public.Box`
    ciphertext.

    :param recipient_key: a :class:`~nacl.public.PublicKey` used to encrypt
        messages and derive nonces, or a :class:`~nacl.public.PrivateKey` used
        to decrypt messages.

    .. versionadded:: 1.2
    """

    _public_key: bytes
    _private_key: bytes | None

    def __init__(self, recipient_key: _Key):
        if isinstance(recipient_key, PublicKey):
            self._public_key = recipient_key.encode(
                encoder=encoding.RawEncoder
            )
            self._private_key = None
        elif isinstance(recipient_key, PrivateKey):
            self._private_key = recipient_key.encode(
                encoder=encoding.RawEncoder
            )
            self._public_key = recipient_key.public_key.encode(
                encoder=encoding.RawEncoder
            )
        else:
            raise exc.TypeError(
                "SealedBox must be created from a PublicKey or a PrivateKey"
            )

    def __bytes__(self) -> bytes:
        return self._public_key

    def encrypt(
        self,
        plaintext: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> bytes:
        """
        Encrypts the plaintext message using a random-generated ephemeral
        key pair and returns a "composed ciphertext", containing both
        the public part of the key pair and the ciphertext proper,
        encoded with the encoder.

        The private part of the ephemeral key-pair will be scrubbed before
        returning the ciphertext, therefore, the sender will not be able to
        decrypt the generated ciphertext.

        :param plaintext: [:class:`bytes`] The plaintext message to encrypt
        :param encoder: The encoder to use to encode the ciphertext
        :return bytes: encoded ciphertext
        """

        ciphertext = nacl.bindings.crypto_box_seal(plaintext, self._public_key)

        encoded_ciphertext = encoder.encode(ciphertext)

        return encoded_ciphertext

    def decrypt(
        self: SealedBox[PrivateKey],
        ciphertext: bytes,
        encoder: encoding.Encoder = encoding.RawEncoder,
    ) -> bytes:
        """
        Decrypts the ciphertext using the ephemeral public key enclosed
        in the ciphertext and the SealedBox private key, returning
        the plaintext message.

        :param ciphertext: [:class:`bytes`] The encrypted message to decrypt
        :param encoder: The encoder used to decode the ciphertext.
        :return bytes: The original plaintext
        :raises TypeError: if this SealedBox was created with a
            :class:`~nacl.public.PublicKey` rather than a
            :class:`~nacl.public.PrivateKey`.
        """
        # Decode our ciphertext
        ciphertext = encoder.decode(ciphertext)

        if self._private_key is None:
            raise TypeError(
                "SealedBoxes created with a public key cannot decrypt"
            )
        plaintext = nacl.bindings.crypto_box_seal_open(
            ciphertext,
            self._public_key,
            self._private_key,
        )

        return plaintext
