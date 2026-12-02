Versioned Message Envelopes
===========================

.. currentmodule:: nacl.envelope

The ciphertexts produced by :class:`nacl.secret.SecretBox` and
:class:`nacl.public.Box` do not declare which cryptosystem or message
format they belong to. Applications which receive messages from
different schemes over a single channel can use the envelope format
provided by :mod:`nacl.envelope` to make every message
self-describing.

An envelope prefixes the combined ``nonce || ciphertext`` with a small
public header::

    magic(4) || version(1) || scheme(1) || nonce || ciphertext

The header is visible to anyone, so a receiver can read the format
version and the :class:`Scheme` before choosing a key, but it is also
*authenticated*: the header bytes are prepended to the plaintext before
encryption and verified after decryption. A successful decryption
therefore proves that the public envelope information and the recovered
plaintext belong to the same authenticated message, and the reported
scheme is the scheme the sender actually used.

Example
-------

.. testcode::

    import nacl.envelope
    import nacl.secret
    import nacl.utils

    key = nacl.utils.random(nacl.secret.SecretBox.KEY_SIZE)
    box = nacl.secret.SecretBox(key)

    # Encrypt and wrap the message in a versioned envelope
    message = box.encrypt_envelope(b"messages from any scheme, one entry point")

    # The same receiving entry point accepts envelopes from any
    # supported scheme; hand it the message and the box to decrypt with
    received = nacl.envelope.decrypt(message, box)

    assert received.plaintext == b"messages from any scheme, one entry point"
    assert received.scheme == nacl.envelope.Scheme.SECRET_BOX
    assert received.version == nacl.envelope.ENVELOPE_VERSION

:class:`nacl.public.Box` supports the same pair of methods,
:meth:`~nacl.public.Box.encrypt_envelope` and
:meth:`~nacl.public.Box.decrypt_envelope`, and the module-level
:func:`encrypt` and :func:`decrypt` functions dispatch on the type of
the box they are given, so both schemes can share a single receiving
entry point.

An envelope can only be decrypted with a box of the scheme it declares;
a :class:`~nacl.secret.SecretBox` envelope passed to a
:class:`~nacl.public.Box` (or vice versa) is rejected.

Legacy messages
---------------

Messages produced by the pre-existing :meth:`~nacl.secret.SecretBox.encrypt`
and :meth:`~nacl.public.Box.encrypt` methods carry no envelope header.
They are rejected by default and are only accepted when the caller
explicitly opts in with ``allow_legacy=True``; they are then reported
with ``version == 0`` and the scheme of the box used to decrypt them:

.. testcode::

    import nacl.envelope
    import nacl.exceptions

    legacy = bytes(box.encrypt(b"an old message"))

    try:
        nacl.envelope.decrypt(legacy, box)
    except nacl.exceptions.ValueError:
        pass  # legacy messages are rejected by default

    received = nacl.envelope.decrypt(legacy, box, allow_legacy=True)
    assert received.plaintext == b"an old message"
    assert received.version == 0

A message which carries the envelope magic but is malformed, truncated,
or declares an unsupported version or scheme is always rejected, whether
or not ``allow_legacy`` is set: opting into legacy messages never
widens the trust placed in envelopes.

API
---

.. autoclass:: Scheme
    :members:

.. autoclass:: DecryptedMessage

.. autofunction:: is_envelope

.. autofunction:: encrypt

.. autofunction:: decrypt

.. autofunction:: seal

.. autofunction:: unseal
