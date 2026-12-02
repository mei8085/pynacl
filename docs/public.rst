Public Key Encryption
=====================

.. currentmodule:: nacl.public

Imagine Alice wants something valuable shipped to her. Because it's valuable,
she wants to make sure it arrives securely (i.e. hasn't been opened or
tampered with) and that it's not a forgery (i.e. it's actually from the sender
she's expecting it to be from and nobody's pulling the old switcheroo).

One way she can do this is by providing the sender (let's call him Bob) with a
high-security box of her choosing. She provides Bob with this box, and
something else: a padlock, but a padlock without a key. Alice is keeping that
key all to herself. Bob can put items in the box then put the padlock onto it.
But once the padlock snaps shut, the box cannot be opened by anyone who
doesn't have Alice's private key.

Here's the twist though: Bob also puts a padlock onto the box. This padlock
uses a key Bob has published to the world, such that if you have one of Bob's
keys, you know a box came from him because Bob's keys will open Bob's padlocks
(let's imagine a world where padlocks cannot be forged even if you know the
key). Bob then sends the box to Alice.

In order for Alice to open the box, she needs two keys: her private key that
opens her own padlock, and Bob's well-known key. If Bob's key doesn't open the
second padlock, then Alice knows that this is not the box she was expecting
from Bob, it's a forgery.

This bidirectional guarantee around identity is known as mutual authentication.


Examples
--------

nacl.public.Box
~~~~~~~~~~~~~~~

The :class:`~nacl.public.Box` class uses the given public and private (secret)
keys to derive a shared key, which is used with the nonce given to encrypt the
given messages and to decrypt the given ciphertexts.  The same shared key will
be generated from both pairing of keys, so given two key pairs belonging to
Alice (pkalice, skalice) and Bob (pkbob, skbob), the key derived from
(pkalice, skbob) will equal that from (pkbob, skalice).

This is how the system works:

.. testcode::

    import nacl.utils
    from nacl.public import PrivateKey, Box

    # Generate Bob's private key, which must be kept secret
    skbob = PrivateKey.generate()

    # Bob's public key can be given to anyone wishing to send
    #   Bob an encrypted message
    pkbob = skbob.public_key

    # Alice does the same and then Alice and Bob exchange public keys
    skalice = PrivateKey.generate()
    pkalice = skalice.public_key

    # Bob wishes to send Alice an encrypted message so Bob must make a Box with
    #   his private key and Alice's public key
    bob_box = Box(skbob, pkalice)

    # This is our message to send, it must be a bytestring as Box will treat it
    #   as just a binary blob of data.
    message = b"Kill all humans"

PyNaCl can automatically generate a random nonce for us, making the encryption
very simple:

.. testcode::

    # Encrypt our message, it will be exactly 40 bytes longer than the
    #   original message as it stores authentication information and the
    #   nonce alongside it.
    encrypted = bob_box.encrypt(message)

However, if we need to use an explicit nonce, it can be passed along with the
message:

.. testcode::

    # This is a nonce, it *MUST* only be used once, but it is not considered
    #   secret and can be transmitted or stored alongside the ciphertext. A
    #   good source of nonces are just sequences of 24 random bytes.
    nonce = nacl.utils.random(Box.NONCE_SIZE)

    encrypted = bob_box.encrypt(message, nonce)

Finally, the message is decrypted (regardless of how the nonce was generated):

.. testcode::

    # Alice creates a second box with her private key to decrypt the message
    alice_box = Box(skalice, pkbob)

    # Decrypt our message, an exception will be raised if the encryption was
    #   tampered with or there was otherwise an error.
    plaintext = alice_box.decrypt(encrypted)
    print(plaintext.decode('utf-8'))

.. testoutput::

    Kill all humans


nacl.public.BoxNegotiationCache
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Every :class:`~nacl.public.Box` construction performs a Curve25519
negotiation (:func:`nacl.bindings.crypto_box_beforenm`) to derive the
32-byte shared key.  A communication program that repeatedly boxes
messages with the same peers using the same local key pair can reuse
those completed negotiations through a
:class:`~nacl.public.BoxNegotiationCache` instance that the caller creates
and owns.  The cache is not global: each instance keeps its own entry
table, lock and counters, so separate cache instances never share cached
secret material.

An entry is owned by the ordered pair of the **local identity** (the
:class:`~nacl.public.PrivateKey` in use) and the **peer cryptographic
identity** (the correspondent's :class:`~nacl.public.PublicKey`).  On a
cache hit the negotiated shared key is reused and the returned
:class:`~nacl.public.Box` behaves exactly like one built directly from the
two keys.  The cache is bounded with a least-recently-used eviction
policy: ``maxsize`` entries are retained at most, and inserting a new
entry evicts the least-recently-used one; a hit marks the entry as
recently used.

A local identity's entries can be revoked at any time with
:meth:`~nacl.public.BoxNegotiationCache.revoke`; revocation is synchronous
and thread-safe, so requests issued after it returns negotiate afresh.
Eviction and revocation only drop the cache's reference to the shared
key — :class:`~nacl.public.Box` objects already handed out keep working,
because each box holds its own key material.  A failed negotiation never
creates an entry and leaves all other entries intact.

.. testcode::

    from nacl.public import PrivateKey, Box, BoxNegotiationCache

    alice = PrivateKey.generate()
    bob = PrivateKey.generate()
    carol = PrivateKey.generate()

    # The caller owns the cache and chooses its bounded capacity.
    cache = BoxNegotiationCache(maxsize=128)

    # First call negotiates; repeated calls for the same pair reuse it.
    bob_box = cache.box(alice, bob.public_key)
    assert cache.misses == 1
    assert cache.box(alice, bob.public_key).shared_key() == (
        bob_box.shared_key()
    )
    assert cache.hits == 1

    # Entries for other peers (or other local identities) are distinct.
    cache.box(alice, carol.public_key)
    assert len(cache) == 2

    # Actively revoke everything cached for Alice's local identity.
    assert cache.revoke(alice) == 2
    assert len(cache) == 0

    # Boxes already delivered remain fully usable.
    message = b"the cache is only a shortcut"
    encrypted = bob_box.encrypt(message)
    assert Box(bob, alice.public_key).decrypt(encrypted) == message


nacl.public.SealedBox
~~~~~~~~~~~~~~~~~~~~~

The :class:`~nacl.public.SealedBox` class encrypts messages addressed
to a specified key-pair by using ephemeral sender's key pairs, which
will be discarded just after encrypting a single plaintext message.

This kind of construction allows sending messages, which only the recipient
can decrypt without providing any kind of cryptographic proof of sender's
authorship.

.. warning:: By design, the recipient will have no means to trace
    the ciphertext to a known author, since the sending
    key pair itself is not bound to any sender's identity, and
    the sender herself will not be able to decrypt the ciphertext
    she just created, since the private part of the key cannot be
    recovered after use.

This is how the system works:

.. testcode::

    import nacl.utils
    from nacl.public import PrivateKey, SealedBox

    # Generate Bob's private key, as we've done in the Box example
    skbob = PrivateKey.generate()
    pkbob = skbob.public_key

    # Alice wishes to send a encrypted message to Bob,
    # but prefers the message to be untraceable
    sealed_box = SealedBox(pkbob)

    # This is Alice's message
    message = b"Kill all kittens"

    # Encrypt the message, it will carry the ephemeral key public part
    # to let Bob decrypt it
    encrypted = sealed_box.encrypt(message)

Now, Bob wants to read the secret message he just received; therefore
he must create a SealedBox using his own private key:

.. testcode::

    unseal_box = SealedBox(skbob)
    # decrypt the received message
    plaintext = unseal_box.decrypt(encrypted)
    print(plaintext.decode('utf-8'))

.. testoutput::

    Kill all kittens


Reference
---------

.. class:: PublicKey(public_key, encoder)

    The public key counterpart to an Curve25519
    :class:`~nacl.public.PrivateKey` for encrypting messages.

    :param bytes public_key: Encoded Curve25519 public key.
    :param encoder: A class that is able to decode the ``public_key``.

.. class:: PrivateKey(private_key, encoder)

    Private key for decrypting messages using the Curve25519 algorithm.

    .. warning:: This **must** be protected and remain secret. Anyone who
        knows the value of your :class:`~nacl.public.PrivateKey` can decrypt
        any message encrypted by the corresponding
        :class:`~nacl.public.PublicKey`

    :param bytes private_key: The private key used to decrypt messages.
    :param encoder: A class that is able to decode the ``private_key``.

    .. attribute:: public_key

        An instance of :class:`~.nacl.public.PublicKey` that corresponds with
        the private key.

    .. classmethod:: generate()

        Generates a random :class:`~nacl.public.PrivateKey` object

        :return: An instance of :class:`~nacl.public.PrivateKey`.

.. class:: Box(private_key, public_key)

    The Box class boxes and unboxes messages between a pair of keys

    The ciphertexts generated by :class:`~nacl.public.Box` include a 16
    byte authenticator which is checked as part of the decryption. An invalid
    authenticator will cause the decrypt function to raise an exception. The
    authenticator is not a signature. Once you've decrypted the message you've
    demonstrated the ability to create arbitrary valid message, so messages you
    send are repudiable. For non-repudiable messages, sign them after
    encryption.

    :param private_key: An instance of :class:`~nacl.public.PrivateKey` used
        to encrypt and decrypt messages
    :param public_key: An instance of :class:`~nacl.public.PublicKey` used to
        encrypt and decrypt messages

    .. classmethod:: decode(encoded, encoder)

        Decodes a serialized :class:`~nacl.public.Box`.

        :return: An instance of :class:`~nacl.public.Box`.

    .. method:: encrypt(plaintext, nonce, encoder)

        Encrypts the plaintext message using the given `nonce` (or generates
        one randomly if omitted) and returns the ciphertext encoded with the
        encoder.

        .. warning:: It is **VITALLY** important that the nonce is a nonce,
            i.e. it is a number used only once for any given key. If you
            fail to do this, you compromise the privacy of the messages
            encrypted.

        :param bytes plaintext: The plaintext message to encrypt.
        :param bytes nonce: The nonce to use in the encryption.
        :param encoder:  A class that is able to decode the ciphertext.

        :return: An instance of :class:`~nacl.utils.EncryptedMessage`.

    .. method:: decrypt(ciphertext, nonce, encoder)

        Decrypts the ciphertext using the `nonce` (explicitly, when passed as a
        parameter or implicitly, when omitted, as part of the ciphertext) and
        returns the plaintext message.

        :param bytes ciphertext: The encrypted message to decrypt.
        :param bytes nonce: The nonce to use in the decryption.
        :param encoder: A class that is able to decode the plaintext.

        :return bytes: The decrypted plaintext.

    .. method:: shared_key()

        Returns the Curve25519 shared secret, that can then be used as a key in
        other symmetric ciphers.

        .. warning:: It is **VITALLY** important that you use a nonce with your
            symmetric cipher. If you fail to do this, you compromise the
            privacy of the messages encrypted. Ensure that the key length of
            your cipher is 32 bytes.

        :return bytes: The shared secret.

.. class:: BoxNegotiationCache(maxsize=128, capacity=None, max_entries=None, max_size=None, size=None)

    A bounded, caller-owned cache of completed :class:`Box` negotiations.
    Entries are keyed by the ordered pair of the local
    :class:`PrivateKey` identity and the peer :class:`PublicKey`
    identity; hits reuse the derived shared key.  The cache uses
    least-recently-used eviction at ``maxsize`` entries and is safe for
    concurrent use from multiple threads.

    :param int maxsize: Maximum number of retained entries (default
        ``128``).  ``0`` disables retention.  Negative values raise
        :class:`~nacl.exceptions.ValueError`; non-integer values raise
        :class:`~nacl.exceptions.TypeError`.  ``capacity``,
        ``max_entries``, ``max_size`` and ``size`` are keyword aliases.

    .. attribute:: maxsize

        The configured capacity (read-only).  ``capacity``,
        ``max_entries``, ``max_size`` and ``maxlen`` are aliases.

    .. attribute:: hits

        Number of cache hits.

    .. attribute:: misses

        Number of negotiations performed.

    .. attribute:: evictions

        Number of entries removed by capacity eviction.

    .. method:: box(local_key, peer_key=None)

        Return a :class:`Box` for the pair, reusing a cached negotiation
        when available.  Accepts :class:`PrivateKey` and
        :class:`PublicKey` objects or raw key bytes; the pair may also be
        passed as a single ``(local_key, peer_key)`` tuple.  The returned
        box owns its shared key and remains usable after the cache entry
        is evicted or revoked.

        ``get_box``, ``get``, ``get_or_create``, ``get_or_create_box``
        and ``create_box`` are aliases.

        :return: A :class:`Box`.

    .. method:: shared_key(local_key, peer_key)

        Return the negotiated 32-byte shared key, caching it on a miss.
        A failed negotiation propagates the underlying exception without
        inserting an entry.

        ``get_shared_key`` and ``negotiate_shared_key`` are aliases.

        :return bytes: The shared key.

    .. method:: revoke(local_identity=None)

        Remove all entries belonging to ``local_identity`` (a
        :class:`PrivateKey`, :class:`PublicKey` or raw key bytes) and
        return the number removed.  With no argument, remove every entry.
        The call is synchronous and atomic: afterwards new requests
        observe the current state and negotiate anew.  Already delivered
        :class:`Box` objects are unaffected.

        ``revoke_identity``, ``revoke_local_identity``,
        ``revoke_local_key`` and ``invalidate`` are aliases.

        :return int: The number of entries removed.

    .. method:: remove(local_key, peer_key)

        Remove the single entry for the pair; return whether it existed.

        ``revoke_pair``, ``delete`` and ``discard`` are aliases.

    .. method:: clear()

        Remove every entry.  ``revoke_all``, ``clear_all``,
        ``clear_cache`` and ``reset`` are aliases.

    .. method:: contains(local_key, peer_key)

        Return whether the pair has a cached negotiation.

    .. method:: size()

        Return the current number of entries (also available via
        ``len(cache)``).

    .. method:: stats()

        Return a mapping with ``size``, ``maxsize``, ``hits``,
        ``misses`` and ``evictions``.

.. class:: SealedBox(receiver_key)

    The SealedBox class can box and unbox messages sent to a receiver key
    using an ephemeral sending key pair.

    .. method:: encrypt(plaintext, encoder)

        Encrypt the message using a Box constructed from an ephemeral
        key-pair and the receiver key.

        The public part of the ephemeral key-pair will be enclosed in the
        returned ciphertext.

        The private part of the ephemeral key-pair will be scrubbed before
        returning the ciphertext, therefore, the sender will not be able
        to decrypt the message.

        :param bytes plaintext: The plaintext message to encrypt.
        :param encoder:  A class that is able to decode the ciphertext.

        :return bytes: The public part of the ephemeral key pair,
                       followed by the encrypted ciphertext

    .. method:: decrypt(ciphertext, encoder)

        Decrypt the message using a Box constructed from the receiver key
        and the ephemeral key enclosed in the ciphertext.

        :param bytes ciphertext: The ciphertext message to decrypt.
        :param encoder:  A class that is able to decode the ciphertext.

        :return bytes: The decrypted message

Algorithm
~~~~~~~~~

* **Public Keys:** `Curve25519 high-speed elliptic curve cryptography <https://cr.yp.to/ecdh.html>`_
