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
Caller-owned bounded cache for completed :class:`nacl.public.Box`
negotiations.

The implementation lives with :class:`nacl.public.Box`; this module is a
short-path re-export for callers that prefer::

    from nacl.box_cache import BoxCache

    cache = BoxCache(maxsize=128)
    box = cache.box(local_private_key, peer_public_key)
"""

from __future__ import annotations

from nacl.public import (
    BoxCache,
    BoxKeyCache,
    BoxNegotiationCache,
    NegotiationCache,
    SharedKeyCache,
)

__all__ = [
    "BoxCache",
    "BoxKeyCache",
    "BoxNegotiationCache",
    "NegotiationCache",
    "SharedKeyCache",
]
