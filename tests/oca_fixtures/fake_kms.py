# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Tenstorrent USA, Inc.
"""A stand-in for AWS KMS, for the tests of what the `aws` signing authority
asks KMS to do.

The `aws` authority reaches KMS through `boto3`, which the suite must run
without. `install()` puts a module of that name in `sys.modules`, so the
signing layer's own `import boto3` finds a `FakeKms` holding one EC private
key. It signs and verifies the digest it is given, as KMS does for a message
type of DIGEST, and refuses what KMS refuses: an algorithm that is not the one
for the key's curve, and a digest of the wrong length.
"""

from __future__ import annotations

import sys
import types

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

# The one signing algorithm KMS accepts for a key on each curve, and its digest.
ALGORITHM_BY_CURVE = {
    "secp256r1": ("ECDSA_SHA_256", hashes.SHA256),
    "secp384r1": ("ECDSA_SHA_384", hashes.SHA384),
}


class FakeKmsError(Exception):
    """A request the real service would refuse."""


class FakeClientError(Exception):
    """Stands in for botocore.exceptions.ClientError, which the signing layer
    imports by name."""


class FakeKms:
    """One EC key held by a pretend KMS, and the sign requests made of it."""

    def __init__(self, private_key):
        self.private_key = private_key
        self.algorithm, self.digest = ALGORITHM_BY_CURVE[private_key.curve.name]
        # (MessageType, SigningAlgorithm, Message) of each sign request.
        self.sign_requests = []

    def client(self, service_name):
        """What boto3.client() returns: this object serves both the `kms` and
        the `sts` calls the signing layer makes."""
        return self

    def get_caller_identity(self):
        return {"Account": "000000000000"}

    def get_public_key(self, KeyId):
        return {"PublicKey": self.private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)}

    def _prehashed(self, message, message_type, signing_algorithm):
        """The ECDSA parameters for a request, or FakeKmsError where KMS would
        refuse it."""
        if signing_algorithm != self.algorithm:
            raise FakeKmsError(f"{signing_algorithm} is not valid for a key on "
                               f"{self.private_key.curve.name}; it takes {self.algorithm}")
        digest = self.digest()
        if message_type != "DIGEST" or len(message) != digest.digest_size:
            raise FakeKmsError(f"expected a {digest.digest_size}-byte DIGEST, got "
                               f"{len(message)} bytes as {message_type}")
        return ec.ECDSA(Prehashed(digest))

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        algorithm = self._prehashed(Message, MessageType, SigningAlgorithm)
        self.sign_requests.append((MessageType, SigningAlgorithm, Message))
        return {"KeyId": KeyId, "Signature": self.private_key.sign(Message, algorithm),
                "ResponseMetadata": {"HTTPStatusCode": 200}}

    def verify(self, KeyId, Message, MessageType, Signature, SigningAlgorithm, DryRun):
        algorithm = self._prehashed(Message, MessageType, SigningAlgorithm)
        try:
            self.private_key.public_key().verify(Signature, Message, algorithm)
            valid = True
        except InvalidSignature:
            valid = False
        return {"KeyId": KeyId, "SignatureValid": valid,
                "ResponseMetadata": {"HTTPStatusCode": 200}}


def install(monkeypatch, private_key) -> FakeKms:
    """Make `import boto3` find a FakeKms holding `private_key`, whether or not
    the aws extra is installed. Returns it, for the test to read back what was
    asked of it."""
    kms = FakeKms(private_key)
    boto3 = types.ModuleType("boto3")
    boto3.client = kms.client
    exceptions = types.ModuleType("botocore.exceptions")
    exceptions.ClientError = FakeClientError
    botocore = types.ModuleType("botocore")
    botocore.exceptions = exceptions
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    monkeypatch.setitem(sys.modules, "botocore", botocore)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", exceptions)
    return kms
