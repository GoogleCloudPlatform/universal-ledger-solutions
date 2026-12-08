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

r"""
02_fetch_transaction.py

This example demonstrates how to query comprehensive transaction details and related metadata on GCUL.
It shows how to:
1. Construct a QueryData RPC request with a TransactionStateQuery for a given transaction digest.
2. Inspect the complete transaction certificate, including execution status, diagnostic status events, and emitted events.
3. Inspect the cryptographic proof of inclusion (round certificate and Merkle path details).
4. Perform a follow-up GetEndpoint RPC call to inspect regional endpoint metadata.
5. If the transaction created or referenced an account, perform a follow-up QueryData RPC call with an AccountQuery to fetch its live ledger metadata.

To run this script:
    python rpc-client/02_fetch_transaction.py <transaction_digest_hex>

Example:
    python rpc-client/02_fetch_transaction.py \
        7edd718224cecddb7d48c72ff31c75bb1487009777e2b6face17a61c18ddf91e
"""

import argparse
import hashlib
import sys

import client_utils
from google.cloud.universalledger.v1 import status_event_pb2
from google.cloud.universalledger.v1 import types_pb2
import grpc


def get_active_endpoint(client: client_utils.GCULClient) -> str:
    """Returns the endpoint resource matching the configured environment.

    In this example, endpoint discovery is composed in the caller on top of
    `GCULClient.list_endpoints()`.
    """
    print(f"Discovering active endpoints in region '{client.region}'...")
    response = client.list_endpoints()
    suffix = f"/endpoints/{client.target_env}"
    for endpoint in response.endpoints:
        if endpoint.name.endswith(suffix):
            print(f"Using active endpoint: {endpoint.name}")
            return endpoint.name
    raise RuntimeError(
        f"GCUL endpoint '{client.target_env}' not found in region "
        f"'{client.region}' for project '{client.project_id}'."
    )


def fetch_transaction_and_metadata(
    client: client_utils.GCULClient,
    endpoint_path: str,
    transaction_digest_hex: str,
) -> None:
    """Queries comprehensive transaction details, proof of inclusion, and related metadata.

    Important authentication and authorization concepts demonstrated in this
    sample:
    - GCP API Gateway Authentication (handled internally by `GCULClient`):
      All RPC requests to the regional endpoint
      (`universalledger.<region>.rep.googleapis.com`)
      must include a valid Google Cloud OAuth 2.0 access token to authenticate
      with Google Cloud IAM.
    - Read-Only Ledger Query via `QueryData`:
      Transaction state queries have no access control restrictions, so in this
      example we submit an anonymous `ClientQuery` (without `sender_id`,
      `expire_time`, or `sender_signature`) via `QueryData` to inspect the
      transaction's inclusion proof and emitted events.
    """
    print("1. Fetching comprehensive transaction state via QueryData...")
    print(f"Transaction Digest: {transaction_digest_hex}\n")

    # Construct an anonymous TransactionStateQuery wrapped in ClientQuery and
    # SignedQueryRequest.
    tx_state_query = types_pb2.TransactionStateQuery(
        transaction_digest_hex=transaction_digest_hex
    )
    client_query = types_pb2.ClientQuery(transaction_state_query=tx_state_query)
    signed_query = types_pb2.SignedQueryRequest(
        serialized_client_query=client_query.SerializeToString()
    )
    response = client.query_data(endpoint_path, signed_query)

    attempts = response.transaction_state.transaction_attempts
    if not attempts:
        print(
            "No transaction attempts found for digest:"
            f" {transaction_digest_hex}"
        )
        return

    discovered_accounts = []

    for i, attempt in enumerate(attempts, start=1):
        status_str = types_pb2.TransactionAttempt.TransactionStatus.Name(
            attempt.status
        )
        print(f"=== Attempt {i} ===")
        print(f"Status: {status_str}")

        if attempt.status_events:
            print("  Status Events:")
            for status_event in attempt.status_events:
                event_type_name = status_event_pb2.EventType.Name(
                    status_event.event_type
                )
                event_time_str = status_event.event_time.ToJsonString()
                round_id = status_event.event_details.execution_details.round_id
                if round_id:
                    print(
                        f"    - {event_type_name} at {event_time_str}"
                        f" (round_id={round_id})"
                    )
                else:
                    print(f"    - {event_type_name} at {event_time_str}")

        if attempt.status == types_pb2.TransactionAttempt.FINALIZED:
            proof = attempt.proof_of_inclusion
            cert = proof.transaction_certificate

            # Transaction Certificate Metadata
            print("\n  [Transaction Certificate]")
            print(f"  Round ID: {cert.round_id}")
            print(
                "  Execution Status Code:"
                f" {cert.transaction_effects.status.code}"
            )

            if cert.transaction_effects.status.message:
                err_msg = cert.transaction_effects.status.message.decode(
                    "utf-8", errors="replace"
                )
                print(f"  Execution Message: {err_msg}")

            if cert.transaction_effects_state_checksum_hex:
                print(
                    "  State Checksum Hex:"
                    f" {cert.transaction_effects_state_checksum_hex}"
                )
            if cert.certification_results_digest_hex:
                print(
                    "  Certification Results Digest Hex:"
                    f" {cert.certification_results_digest_hex}"
                )

            # Transaction Events
            if cert.events:
                print("\n  [Emitted Events]")
                for event in cert.events:
                    print(f"  - Event Type: {event.type}")
                    if event.attributes:
                        for attr in event.attributes:
                            print(f"      {attr.key}: {attr.value}")
                            is_account_attr = (
                                "account_id" in attr.key
                                or attr.key == "account"
                                or (
                                    event.type == "transaction_output"
                                    and attr.key == "value"
                                )
                            )
                            if (
                                is_account_attr
                                and attr.value not in discovered_accounts
                            ):
                                discovered_accounts.append(attr.value)
            else:
                print("\n  [Emitted Events]: None")

            # Round Certificate Metadata (Proof of Inclusion)
            round_cert = proof.round_certificate
            if round_cert.round_id:
                print("\n  [Round Certificate Metadata]")
                print(f"  Round ID: {round_cert.round_id}")
                print(f"  Validator ID: {round_cert.validator_id}")
                print(f"  Round Finalized: {round_cert.is_finalized}")
                if round_cert.round_state_checksum_hex:
                    print(
                        "  Round State Checksum Hex:"
                        f" {round_cert.round_state_checksum_hex}"
                    )
                if round_cert.merkle_tree.root_digest_hex:
                    print(
                        "  Merkle Tree Root Digest Hex:"
                        f" {round_cert.merkle_tree.root_digest_hex}"
                    )
                print(
                    "  Transactions in Round:"
                    f" {round_cert.merkle_tree.num_transactions}"
                )
                print(
                    "  Validator Signature Count:"
                    f" {len(round_cert.validator_signatures)}"
                )

            # Merkle Proof Path
            if proof.path_to_round_root:
                print(
                    "  Merkle Inclusion Path Depth:"
                    f" {len(proof.path_to_round_root)} nodes"
                )

        print()

    # Follow-up RPC 1: Inspect Endpoint Metadata
    print("2. Fetching follow-up endpoint metadata (GetEndpoint)...")
    try:
        endpoint_info = client.get_endpoint(endpoint_path)
        print(f"  Endpoint Resource Name: {endpoint_info.name}\n")
    except grpc.RpcError as exc:
        print(f"  Could not inspect endpoint details: {exc.details()}\n")

    # Follow-up RPC 2: Inspect Account Metadata for Discovered Account IDs
    if discovered_accounts:
        for account_id in discovered_accounts:
            print(
                "3. Fetching follow-up ledger account metadata for"
                f" '{account_id}' via QueryData..."
            )
            try:
                # For demonstration purposes, we use an anonymous AccountQuery.
                # Public fields (sequence_number, public_key) are returned,
                # while sensitive fields (such as user balances) are listed in
                # `redacted_fields`.
                account_resp = client.query_account(endpoint_path, account_id)
                acc = account_resp.account
                print(f"  Account ID: {account_id}")
                print(f"  Latest Sequence Number: {acc.sequence_number}")
                if acc.public_key:
                    fp = hashlib.sha256(acc.public_key).hexdigest()[:16]
                    print(f"  Primary Public Key SHA256 Prefix: {fp}")
                if account_resp.redacted_fields:
                    redacted_paths = []
                    for rf in account_resp.redacted_fields:
                        redacted_paths.extend(rf.redacted_path.paths)
                    print(
                        "  Redacted Fields (anonymous query):"
                        f" {', '.join(redacted_paths)}"
                    )
                print()
            except grpc.RpcError as exc:
                print(
                    f"  Could not inspect account metadata: {exc.details()}\n"
                )


def main() -> str | None:
    parser = argparse.ArgumentParser(
        description=(
            "Query comprehensive transaction details, inclusion proofs, and"
            " related metadata on Google Cloud Universal Ledger (GCUL)."
        )
    )
    parser.add_argument(
        "transaction_digest_hex",
        help="The 64-character SHA-256 hex digest of the transaction to query.",
    )
    args = parser.parse_args()

    try:
        with client_utils.GCULClient() as client:
            endpoint_path = get_active_endpoint(client)
            try:
                fetch_transaction_and_metadata(
                    client=client,
                    endpoint_path=endpoint_path,
                    transaction_digest_hex=args.transaction_digest_hex,
                )
            except grpc.RpcError as exc:
                return (
                    f"RPC error while querying transaction: {exc.code().name}:"
                    f" {exc.details()}"
                )
    except ValueError as exc:
        return str(exc)


if __name__ == "__main__":
    sys.exit(main())
