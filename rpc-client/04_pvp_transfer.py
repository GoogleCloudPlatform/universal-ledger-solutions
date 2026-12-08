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
04_pvp_transfer.py

This example demonstrates how to perform an atomic Payment-vs-Payment (PVP) transfer
between two accounts using a chained transaction on GCUL.

It shows how to:
1. Query Account A for its latest sequence number.
2. Construct and sign two inner Transfer transactions (with chained_unit=True).
3. Construct the outer ClientTransaction containing the TransactionChain.
4. Compute the combined digest for the chain and sign it with both KMS keys.
5. Submit the chain transaction and poll until finalized.

To run this script:
    python rpc-client/04_pvp_transfer.py <account_a> <kms_key_a> <account_b> <kms_key_b>

Example:
    python rpc-client/04_pvp_transfer.py \
        1:USR:USD:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae \
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1 \
        1:USR:USD:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypaf \
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1
"""

import argparse
import hashlib
import sys

import client_utils
from google.cloud.universalledger.v1 import common_pb2
from google.cloud.universalledger.v1 import transactions_pb2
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


def main() -> str | None:
    parser = argparse.ArgumentParser(
        description=(
            "Perform an atomic PVP transfer between two accounts using a"
            " chained transaction."
        )
    )
    parser.add_argument("account_a", help="The account ID of Party A.")
    parser.add_argument(
        "kms_key_a", help="The Cloud KMS key version resource name for Party A."
    )
    parser.add_argument("account_b", help="The account ID of Party B.")
    parser.add_argument(
        "kms_key_b", help="The Cloud KMS key version resource name for Party B."
    )
    args = parser.parse_args()

    account_a = args.account_a
    kms_key_a = args.kms_key_a
    account_b = args.account_b
    kms_key_b = args.kms_key_b

    # Initialize the client using the utility context manager
    try:
        with client_utils.GCULClient() as client:
            # 1. Discover the active ledger endpoint.
            try:
                endpoint_path = get_active_endpoint(client)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to discover endpoints: {exc}"

            # 2. Fetch the latest sequence number and pre-balances via signed
            #    QueryData requests. User balances are access-controlled on the
            #    ledger; in this example, each party signs its own AccountQuery
            #    with Cloud KMS so the balance field is not redacted.
            print(f"Querying Account A '{account_a}'...")
            try:
                account_response = client.query_account(
                    endpoint_path,
                    account_a,
                    sender_id=account_a,
                    kms_key_name=kms_key_a,
                )
                sequence_number = account_response.account.sequence_number
                balance_a_pre = (
                    account_response.account.user_details.balance.value
                )
                print(f"Account A latest sequence number: {sequence_number}")
            except grpc.RpcError as exc:
                return (
                    f"Failed to query Account A: {exc.code().name}:"
                    f" {exc.details()}"
                )

            print(
                f"Querying account '{account_b}' for pre-transaction balance..."
            )
            try:
                account_b_response = client.query_account(
                    endpoint_path,
                    account_b,
                    sender_id=account_b,
                    kms_key_name=kms_key_b,
                )
                balance_b_pre = (
                    account_b_response.account.user_details.balance.value
                )
            except grpc.RpcError as exc:
                return (
                    f"Failed to query account B: {exc.code().name}:"
                    f" {exc.details()}"
                )

            print("\nPre-transaction Balances:")
            print(f" - Account A ({account_a}): {balance_a_pre:,}")
            print(f" - Account B ({account_b}): {balance_b_pre:,}")

            # 3. Construct the inner transactions.
            # Tx 1: Account A -> Account B (1 unit)
            # Tx 2: Account B -> Account A (42 units)
            # Every ClientTransaction (including chained units) must specify
            # `network` to prevent cross-network replay attacks.
            print("\nConstructing inner Transfer transactions...")
            tx1_payload = transactions_pb2.Transfer(
                beneficiary_id=account_b,
                amount=common_pb2.CurrencyValue(value=1),
            )
            ct1 = types_pb2.ClientTransaction(
                sender_id=account_a,
                network=client.target_env,
                transfer_transaction=tx1_payload,
                chained_unit=True,  # Marks this transaction as part of a chain
            )

            tx2_payload = transactions_pb2.Transfer(
                beneficiary_id=account_a,
                amount=common_pb2.CurrencyValue(value=42),
            )
            ct2 = types_pb2.ClientTransaction(
                sender_id=account_b,
                network=client.target_env,
                transfer_transaction=tx2_payload,
                chained_unit=True,  # Marks this transaction as part of a chain
            )

            # 4. Sign the inner transactions.
            print("Signing inner transactions...")
            serialized_ct1 = ct1.SerializeToString()
            digest_ct1 = hashlib.sha256(serialized_ct1).digest()
            sig_ct1 = client.sign_digest(kms_key_a, digest_ct1)
            st1 = types_pb2.SignedTransaction(
                serialized_client_transaction=serialized_ct1,
                sender_signature=sig_ct1,
            )

            serialized_ct2 = ct2.SerializeToString()
            digest_ct2 = hashlib.sha256(serialized_ct2).digest()
            sig_ct2 = client.sign_digest(kms_key_b, digest_ct2)
            st2 = types_pb2.SignedTransaction(
                serialized_client_transaction=serialized_ct2,
                sender_signature=sig_ct2,
            )

            # 5. Construct the outer chain transaction.
            print("\nConstructing outer chain transaction...")
            serialized_st1 = st1.SerializeToString()
            serialized_st2 = st2.SerializeToString()

            chain_payload = types_pb2.TransactionChain(
                units=[serialized_st1, serialized_st2]
            )
            ct_chain = types_pb2.ClientTransaction(
                sender_id=account_a,
                sequence_number=sequence_number,
                network=client.target_env,
                other_signatory_ids=[
                    account_b
                ],  # Party B is an additional signatory of the chain
                chain=chain_payload,
            )

            # 6. Calculate the combined chain digest.
            # The digest is the SHA-256 hash of the concatenation of:
            # - The digest of the outer chain ClientTransaction.
            # - The digest of each serialized SignedTransaction unit in the
            #   chain.
            serialized_ct_chain = ct_chain.SerializeToString()
            digest_ct_chain = hashlib.sha256(serialized_ct_chain).digest()
            digest_st1_envelope = hashlib.sha256(serialized_st1).digest()
            digest_st2_envelope = hashlib.sha256(serialized_st2).digest()

            combined_message = (
                digest_ct_chain + digest_st1_envelope + digest_st2_envelope
            )
            combined_digest = hashlib.sha256(combined_message).digest()

            # 7. Sign the combined digest with both keys.
            print("Signing combined chain digest with both keys...")
            sig_chain_a = client.sign_digest(kms_key_a, combined_digest)
            sig_chain_b = client.sign_digest(kms_key_b, combined_digest)

            # Wrap in the final SignedTransaction envelope.
            st_chain = types_pb2.SignedTransaction(
                serialized_client_transaction=serialized_ct_chain,
                sender_signature=sig_chain_a,
                other_signatures=[sig_chain_b],
            )

            # 8. Submit the chain transaction to the ledger.
            print("Submitting PVP chain transaction...")
            try:
                submit_response = client.submit_transaction(
                    endpoint_path, st_chain
                )
                tx_digest = submit_response.transaction_digest_hex
                print(f"Transaction submitted. Digest: {tx_digest}")
            except grpc.RpcError as exc:
                return (
                    f"Failed to submit transaction: {exc.code().name}:"
                    f" {exc.details()}"
                )

            # 9. Poll the transaction state until it is finalized.
            try:
                cert = client.poll_transaction_finalized(
                    endpoint_path, tx_digest
                )
            except Exception as exc:  # noqa: BLE001
                return f"Failed waiting for transaction: {exc}"

            print("\nSuccess! PVP Chained Transaction Finalized.")
            print(f"Transaction Digest: {cert.transaction_digest_hex}")
            print("Events emitted:")
            for event in cert.events:
                print(f" - Type: {event.type}")
                for attr in event.attributes:
                    print(f"     {attr.key} = {attr.value}")

            # Query post-transaction balances via signed QueryData requests
            print("\nQuerying post-transaction balances...")
            try:
                account_a_response = client.query_account(
                    endpoint_path,
                    account_a,
                    sender_id=account_a,
                    kms_key_name=kms_key_a,
                )
                balance_a_post = (
                    account_a_response.account.user_details.balance.value
                )

                account_b_response = client.query_account(
                    endpoint_path,
                    account_b,
                    sender_id=account_b,
                    kms_key_name=kms_key_b,
                )
                balance_b_post = (
                    account_b_response.account.user_details.balance.value
                )
            except grpc.RpcError as exc:
                return (
                    "Failed to query post-transaction balances:"
                    f" {exc.code().name}: {exc.details()}"
                )

            change_a = balance_a_post - balance_a_pre
            change_b = balance_b_post - balance_b_pre
            change_a_str = (
                f"+{change_a:,}"
                if change_a > 0
                else (f"{change_a:,}" if change_a < 0 else "±0")
            )
            change_b_str = (
                f"+{change_b:,}"
                if change_b > 0
                else (f"{change_b:,}" if change_b < 0 else "±0")
            )

            print("\nPost-transaction Balances:")
            print(
                f" - Account A ({account_a}): {balance_a_post:,} (Change:"
                f" {change_a_str})"
            )
            print(
                f" - Account B ({account_b}): {balance_b_post:,} (Change:"
                f" {change_b_str})"
            )

    except ValueError as exc:
        return str(exc)


if __name__ == "__main__":
    sys.exit(main())
