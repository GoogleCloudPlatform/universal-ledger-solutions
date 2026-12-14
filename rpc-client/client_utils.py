# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# ==============================================================================
# DISCLAIMER: THIS IS EXAMPLE CODE
# This code is provided strictly for educational and demonstration purposes.
# It is not intended for use in production environments.
# ==============================================================================

"""client_utils.py

Shared non-production helpers for the GCUL RPC client examples, covering
credential loading, TLS-encrypted gRPC RPC wrappers, and Cloud KMS signing.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time

# Suppress gRPC C-core INFO logging and disable fork support warnings.
# Must run before importing `grpc` so the C-core initializes with these flags.
os.environ["GRPC_VERBOSITY"] = "ERROR"
os.environ["GRPC_ENABLE_FORK_SUPPORT"] = "false"

from dotenv import load_dotenv
import google.auth
import google.auth.transport.requests
from google.cloud import kms
from google.cloud.universalledger.v1 import types_pb2
from google.cloud.universalledger.v1 import universalledger_pb2
from google.cloud.universalledger.v1 import universalledger_pb2_grpc
from google.protobuf import timestamp_pb2
import grpc

# Load environment variables from .env
load_dotenv()

_LOGGER = logging.getLogger(__name__)

_KMS_ALGORITHM = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm

# GCUL-supported Cloud KMS algorithms whose AsymmetricSign RPC requires raw
# message bytes in `data` instead of a pre-computed hash in `digest`. Pure
# ML-DSA (FIPS 204) hashes the message internally, so Cloud KMS rejects
# pre-hashed digests.
_RAW_DATA_SIGN_ALGORITHMS = frozenset(
    {
        _KMS_ALGORITHM.PQ_SIGN_ML_DSA_44,
        _KMS_ALGORITHM.PQ_SIGN_ML_DSA_65,
    }
)

_RAW_DATA_PROTECTION_LEVELS = frozenset(
    {
        kms.ProtectionLevel.EXTERNAL,
        kms.ProtectionLevel.EXTERNAL_VPC,
    }
)


class GCULClient:
    """Manages GCUL credentials, gRPC RPC wrappers, and Cloud KMS signing.

    In this example helper, low-level transport, authentication metadata, and
    the Cloud KMS client are kept private so caller scripts can compose ledger
    workflows strictly through explicit RPC and signing methods.
    """

    def __init__(self):
        self.project_id = os.getenv("GCP_PROJECT_ID")
        self.region = os.getenv("GCP_REGION")

        if not self.project_id or not self.region:
            raise ValueError(
                "Error: GCP_PROJECT_ID and GCP_REGION environment variables "
                "must be set."
            )

        self.target_env = os.getenv("GCUL_TARGET_ENV", "integration-testing")
        # Connect to the regional endpoint
        # (universalledger.<region>.rep.googleapis.com) to ensure low-latency
        # routing and regional isolation.
        self._api_endpoint = os.getenv(
            "GCUL_API_ENDPOINT",
            f"universalledger.{self.region}.rep.googleapis.com",
        )
        self._scopes = [
            os.getenv(
                "GCUL_SCOPES",
                "https://www.googleapis.com/auth/cloud-platform",
            )
        ]

        # Get the application default credentials.
        self._credentials, _ = google.auth.default(scopes=self._scopes)

        # Refresh the credentials to obtain the access token.
        refresh_request = google.auth.transport.requests.Request()
        self._credentials.refresh(refresh_request)

        # Pre-initialize the Cloud KMS client with the refreshed credentials
        # before opening the gRPC channel so any subprocess calls (such as mTLS
        # helper discovery) occur prior to gRPC socket creation.
        self._kms_client = kms.KeyManagementServiceClient(
            credentials=self._credentials,
            transport="rest",
        )

        # Create a TLS-encrypted gRPC channel to the regional API endpoint.
        channel_credentials = grpc.ssl_channel_credentials()
        self._channel = grpc.secure_channel(
            self._api_endpoint,
            channel_credentials,
        )
        self._stub = universalledger_pb2_grpc.UniversalLedgerStub(self._channel)
        self._metadata = [
            ("authorization", f"Bearer {self._credentials.token}")
        ]

    def _request_metadata(
        self,
        param_name: str,
        param_value: str,
    ) -> list[tuple[str, str]]:
        """Builds authorization and regional routing metadata for an RPC."""
        return self._metadata + [
            ("x-goog-request-params", f"{param_name}={param_value}")
        ]

    def list_endpoints(
        self,
        parent: str | None = None,
    ) -> universalledger_pb2.ListEndpointsResponse:
        """Lists GCUL endpoints under the given (or configured) location.

        For demonstration purposes, omitting `parent` queries the location
        derived from `GCP_PROJECT_ID` and `GCP_REGION`.
        """
        resolved_parent = (
            parent
            if parent is not None
            else f"projects/{self.project_id}/locations/{self.region}"
        )
        request = universalledger_pb2.ListEndpointsRequest(
            parent=resolved_parent
        )
        metadata = self._request_metadata("parent", resolved_parent)
        return self._stub.ListEndpoints(request, metadata=metadata)

    def get_endpoint(
        self,
        endpoint_path: str,
    ) -> universalledger_pb2.Endpoint:
        """Fetches metadata for a single GCUL endpoint resource."""
        request = universalledger_pb2.GetEndpointRequest(name=endpoint_path)
        return self._stub.GetEndpoint(request, metadata=self._metadata)

    def query_data(
        self,
        endpoint_path: str,
        signed_query: types_pb2.SignedQueryRequest,
    ) -> universalledger_pb2.QueryDataResponse:
        """Sends a SignedQueryRequest via the QueryData RPC.

        In this example, callers may supply either an anonymous query (for
        public ledger state) or a Cloud KMS-signed query (for access-controlled
        fields such as account balances).
        """
        request = universalledger_pb2.QueryDataRequest(
            endpoint=endpoint_path,
            serialized_signed_query_request=signed_query.SerializeToString(),
        )
        metadata = self._request_metadata("endpoint", endpoint_path)
        return self._stub.QueryData(request, metadata=metadata)

    def submit_transaction(
        self,
        endpoint_path: str,
        signed_tx: types_pb2.SignedTransaction,
    ) -> universalledger_pb2.SubmitTransactionResponse:
        """Submits a SignedTransaction envelope via SubmitTransaction."""
        request = universalledger_pb2.SubmitTransactionRequest(
            endpoint=endpoint_path,
            serialized_signed_transaction=signed_tx.SerializeToString(),
        )
        metadata = self._request_metadata("endpoint", endpoint_path)
        return self._stub.SubmitTransaction(request, metadata=metadata)

    def query_account(
        self,
        endpoint_path: str,
        account_id: str,
        sender_id: str | None = None,
        kms_key_name: str | None = None,
    ) -> universalledger_pb2.QueryDataResponse:
        """Queries the ledger for account details using the QueryData API.

        In this example helper, providing `sender_id` and `kms_key_name` signs
        the ClientQuery with Cloud KMS. Signing is required by the ledger's
        access control model when reading sensitive fields such as an account's
        balance; otherwise, those fields are redacted in the response. Public
        fields (like `sequence_number` and `public_key`) can be queried
        anonymously.
        """
        account_query = types_pb2.AccountQuery(account_id=account_id)

        if sender_id and kms_key_name:
            # Signed queries require a short-lived expiration timestamp (at
            # most 5 minutes in the future) to prevent replay of captured reads.
            expire_time = timestamp_pb2.Timestamp(
                seconds=int(time.time()) + 120
            )
            client_query = types_pb2.ClientQuery(
                account_query=account_query,
                sender_id=sender_id,
                expire_time=expire_time,
            )
            signature = self.sign_query(kms_key_name, client_query)
            signed_query = types_pb2.SignedQueryRequest(
                serialized_client_query=client_query.SerializeToString(),
                sender_signature=signature,
            )
        else:
            # Anonymous query for public fields (sequence_number, public_key).
            client_query = types_pb2.ClientQuery(account_query=account_query)
            signed_query = types_pb2.SignedQueryRequest(
                serialized_client_query=client_query.SerializeToString()
            )

        return self.query_data(endpoint_path, signed_query)

    def close(self) -> None:
        """Closes the underlying gRPC channel."""
        self._channel.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def poll_transaction_finalized(
        self,
        endpoint: str,
        tx_digest: str,
        max_attempts: int = 20,
        delay_seconds: float = 2.0,
    ) -> types_pb2.TransactionCertificate:
        """Polls the transaction state via the QueryData API until it is finalized.

        Returns:
          The TransactionCertificate when the transaction is successfully
          finalized.

        Raises:
          RuntimeError: If the transaction fails on the ledger or if it does not
          finalize within the max attempts.
          grpc.RpcError: If a gRPC call fails.
        """
        _LOGGER.info("Waiting for transaction finalization...")
        # In this example, we build an anonymous TransactionStateQuery wrapped
        # in a ClientQuery and SignedQueryRequest. Transaction state queries
        # have no access control restrictions, so no signature is required.
        tx_state_query = types_pb2.TransactionStateQuery(
            transaction_digest_hex=tx_digest
        )
        client_query = types_pb2.ClientQuery(
            transaction_state_query=tx_state_query
        )
        signed_query = types_pb2.SignedQueryRequest(
            serialized_client_query=client_query.SerializeToString()
        )

        for attempt_num in range(1, max_attempts + 1):
            time.sleep(delay_seconds)
            state_response = self.query_data(endpoint, signed_query)

            attempts = state_response.transaction_state.transaction_attempts
            for attempt in attempts:
                status_str = (
                    types_pb2.TransactionAttempt.TransactionStatus.Name(
                        attempt.status
                    )
                )
                _LOGGER.info(
                    " - Attempt %s: Status is %s", attempt_num, status_str
                )

                if attempt.status == types_pb2.TransactionAttempt.FINALIZED:
                    cert = attempt.proof_of_inclusion.transaction_certificate

                    # Check transaction execution status
                    if cert.transaction_effects.status.code != 0:
                        err_msg = (
                            cert.transaction_effects.status.message.decode()
                        )
                        raise RuntimeError(
                            "Transaction failed on-ledger with code"
                            f" {cert.transaction_effects.status.code}:"
                            f" {err_msg}"
                        )

                    return cert

        raise RuntimeError(
            f"Transaction did not finalize within {max_attempts} attempts."
        )

    def _get_public_key(self, kms_key_name: str) -> kms.PublicKey:
        """Fetches a Cloud KMS PublicKey response in PEM format.

        In this example helper, we explicitly request `PublicKeyFormat.PEM`
        because Cloud KMS requires an explicit format for post-quantum keys
        such as `PQ_SIGN_ML_DSA_65` and returns PEM bytes in `public_key.data`
        for both classical and post-quantum keys.
        """
        return self._kms_client.get_public_key(
            request={
                "name": kms_key_name,
                "public_key_format": kms.PublicKey.PublicKeyFormat.PEM,
            }
        )

    def sign_digest(self, kms_key_name: str, digest_bytes: bytes) -> bytes:
        """Signs a 32-byte SHA-256 digest using Google Cloud KMS.

        In this example, signing delegates to the Cloud KMS client instance
        owned by this `GCULClient`.
        """
        _LOGGER.info("Signing digest with Cloud KMS key: %s...", kms_key_name)
        sign_response = self._kms_client.asymmetric_sign(
            request={
                "name": kms_key_name,
                "digest": {"sha256": digest_bytes},
            }
        )
        return sign_response.signature

    def sign_data(self, kms_key_name: str, data_bytes: bytes) -> bytes:
        """Signs raw message bytes directly using Google Cloud KMS.

        In this example, raw-data signing is used for post-quantum algorithms
        such as `PQ_SIGN_ML_DSA_65` (FIPS 204), which hash the message
        internally and therefore require `data` rather than `digest`.
        """
        _LOGGER.info("Signing raw data with Cloud KMS key: %s...", kms_key_name)
        sign_response = self._kms_client.asymmetric_sign(
            request={
                "name": kms_key_name,
                "data": data_bytes,
            }
        )
        return sign_response.signature

    def sign_bytes(self, kms_key_name: str, payload_bytes: bytes) -> bytes:
        """Signs payload bytes using the KMS mode required by the key algorithm.

        In this example helper, we inspect the Cloud KMS key algorithm so
        callers can sign with either classical EC P-256 keys (SHA-256 digest
        signing) or post-quantum ML-DSA keys (raw-data signing).
        """
        public_key = self._get_public_key(kms_key_name)
        if (
            public_key.algorithm in _RAW_DATA_SIGN_ALGORITHMS
            or public_key.protection_level in _RAW_DATA_PROTECTION_LEVELS
        ):
            return self.sign_data(kms_key_name, payload_bytes)
        digest = hashlib.sha256(payload_bytes).digest()
        return self.sign_digest(kms_key_name, digest)

    def sign_transaction(
        self,
        kms_key_name: str,
        client_tx: types_pb2.ClientTransaction,
    ) -> bytes:
        """Signs a ClientTransaction using Google Cloud KMS."""
        serialized_tx = client_tx.SerializeToString()
        return self.sign_bytes(kms_key_name, serialized_tx)

    def sign_query(
        self,
        kms_key_name: str,
        client_query: types_pb2.ClientQuery,
    ) -> bytes:
        """Signs a ClientQuery with Cloud KMS for authenticated queries."""
        serialized_query = client_query.SerializeToString()
        return self.sign_bytes(kms_key_name, serialized_query)

    def get_public_key_pem(self, kms_key_name: str) -> bytes:
        """Retrieves the public key PEM bytes from Google Cloud KMS.

        In this example helper, requesting `PublicKeyFormat.PEM` populates
        `public_key.data` for both classical EC and post-quantum ML-DSA keys,
        falling back to the legacy `pem` field if populated instead.
        """
        response = self._get_public_key(kms_key_name)
        if response.public_key.data:
            return response.public_key.data
        return response.pem.encode()

    def get_key_algorithm(
        self, kms_key_name: str
    ) -> kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm:
        """Returns the Cloud KMS algorithm configured for a key version."""
        return self._get_public_key(kms_key_name).algorithm
