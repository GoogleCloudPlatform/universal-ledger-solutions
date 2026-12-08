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
03_create_token_manager.py

This example demonstrates how a Currency Operator can create a new Token Manager on GCUL.
It shows how to:
1. Query the operator's account to obtain the latest sequence number.
2. Construct a CreateTokenManager transaction.
3. Sign the transaction payload using Google Cloud KMS.
4. Submit the transaction to the ledger.
5. Poll the transaction state until it is finalized.
6. Extract and print the newly created Token Manager ID from the transaction certificate.

To run this script:
    python rpc-client/03_create_token_manager.py <currency_operator_id> <kms_key_name>

Example:
    python rpc-client/03_create_token_manager.py \
        1:COP:EUR:00z74HpCV8BUwrZMEMXygvWhejsJQhxAkbLg1aGvPJMc0 \
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1
"""

import argparse
import sys

import client_utils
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
            "Create a new Token Manager on the Google Cloud Universal Ledger"
            " (GCUL)."
        )
    )
    parser.add_argument(
        "currency_operator_id",
        help=(
            "The account ID of the Currency Operator performing the"
            " transaction."
        ),
    )
    parser.add_argument(
        "kms_key_name",
        help=(
            "The Google Cloud KMS key version resource name used to sign the"
            " transaction."
        ),
    )
    args = parser.parse_args()

    currency_operator_id = args.currency_operator_id
    kms_key_name = args.kms_key_name

    # Initialize the client using the utility context manager
    try:
        with client_utils.GCULClient() as client:
            # 1. Discover the active ledger endpoint.
            try:
                endpoint_path = get_active_endpoint(client)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to discover endpoints: {exc}"

            # 2. Fetch the latest sequence number for the Currency Operator
            #    account.
            print(
                f"Querying account '{currency_operator_id}' for the latest "
                "sequence number..."
            )
            try:
                account_response = client.query_account(
                    endpoint_path, currency_operator_id
                )
                sequence_number = account_response.account.sequence_number
                print(f"Latest sequence number: {sequence_number}")
            except grpc.RpcError as exc:
                return (
                    f"Failed to query operator account: {exc.code().name}:"
                    f" {exc.details()}"
                )

            # 3. Construct the CreateTokenManager payload.
            # Retrieve the actual public key from Cloud KMS.
            try:
                print("Retrieving public key from Cloud KMS...")
                public_key_pem = client.get_public_key_pem(kms_key_name)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to retrieve public key from KMS: {exc}"

            create_tm_payload = transactions_pb2.CreateTokenManager(
                public_key=public_key_pem,
                key_format=transactions_pb2.KEY_FORMAT_PEM_EC_P256_SHA256,
                account_comment="Token Manager for USD Digital Asset",
            )

            # 4. Construct the ClientTransaction.
            # In this example, we set `network=client.target_env` to bind the
            # signed transaction to a specific ledger network and prevent
            # cross-network replay attacks.
            client_tx = types_pb2.ClientTransaction(
                sender_id=currency_operator_id,
                sequence_number=sequence_number,
                network=client.target_env,
                create_token_manager_transaction=create_tm_payload,
            )

            # 5. Sign the transaction using Google Cloud KMS.
            try:
                signature = client.sign_transaction(kms_key_name, client_tx)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to sign transaction with KMS: {exc}"

            signed_tx = types_pb2.SignedTransaction(
                serialized_client_transaction=client_tx.SerializeToString(),
                sender_signature=signature,
            )

            # 6. Submit the transaction to the ledger.
            print("Submitting CreateTokenManager transaction...")
            try:
                submit_response = client.submit_transaction(
                    endpoint_path, signed_tx
                )
                tx_digest = submit_response.transaction_digest_hex
                print(f"Transaction submitted. Digest: {tx_digest}")
            except grpc.RpcError as exc:
                return (
                    f"Failed to submit transaction: {exc.code().name}:"
                    f" {exc.details()}"
                )

            # 7. Poll the transaction state until it is finalized.
            try:
                cert = client.poll_transaction_finalized(
                    endpoint_path, tx_digest
                )
            except Exception as exc:  # noqa: BLE001
                return f"Failed waiting for transaction: {exc}"

            # 8. Extract the created Token Manager ID from the certificate
            #    events.
            token_manager_id = None
            for event in cert.events:
                if event.type == "transaction_output":
                    for attr in event.attributes:
                        if attr.key == "value":
                            token_manager_id = attr.value
                            break

            if not token_manager_id:
                return (
                    "Transaction completed but Token Manager ID was not found"
                    " in the certificate events."
                )

            print(f"\nSuccess! Created Token Manager ID: {token_manager_id}")
    except ValueError as exc:
        return str(exc)


if __name__ == "__main__":
    sys.exit(main())
