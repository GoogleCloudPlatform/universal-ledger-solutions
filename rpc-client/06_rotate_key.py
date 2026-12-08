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

"""
06_rotate_key.py

In this example, we demonstrate how to rotate the signing public key of an account
on the Google Cloud Universal Ledger (GCUL).

To prevent accidental lockouts, GCUL enforces that a key replacement transaction
must be signed by a key slot other than the one being modified. Therefore,
rotating an account's primary key requires a multi-step sequence using both
the PRIMARY and ALTERNATE key slots:

1. Add the new key to the ALTERNATE key slot (signed by the CURRENT key in the PRIMARY slot).
2. Replace the key in the PRIMARY slot with the new key (signed by the NEW key in the ALTERNATE slot).
3. Remove the new key from the ALTERNATE slot to clean up (signed by the NEW key in the PRIMARY slot).
4. Verify that the PRIMARY key on-ledger has updated.

To run this script:
    python rpc-client/06_rotate_key.py <user_account_id> <current_kms_key_name> <new_kms_key_name>

Example:
    python rpc-client/06_rotate_key.py \\
        1:USR:USD:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae \\
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1 \\
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/2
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


def get_account_info(
    client: client_utils.GCULClient, endpoint_path: str, account_id: str
) -> tuple[int, bytes]:
    """Queries the ledger via QueryData for the current sequence number and public key of the account."""
    print(f"Querying account '{account_id}'...")
    # In this example, sequence_number and public_key are public account fields,
    # so an anonymous QueryData request is sufficient.
    account_response = client.query_account(endpoint_path, account_id)
    return (
        account_response.account.sequence_number,
        account_response.account.public_key,
    )


def get_key_fingerprint(pub_key: bytes) -> str:
    """Generates a short SHA-256 fingerprint for a public key to make it easy to compare."""
    return hashlib.sha256(pub_key).hexdigest()[:16]


def execute_replace_key(
    client: client_utils.GCULClient,
    endpoint_path: str,
    account_id: str,
    seq_num: int,
    signing_kms_key_name: str,
    signing_key_slot: common_pb2.KeySlot,
    target_key_slot: common_pb2.KeySlot,
    target_kms_key_name: str,
) -> str:
    """Constructs, signs, and submits a ReplaceSigningPublicKey transaction."""
    # Retrieve the target public key from Cloud KMS.
    print(
        "Retrieving target public key from Cloud KMS"
        f" ({target_kms_key_name})..."
    )
    target_public_key = client.get_public_key_pem(target_kms_key_name)

    # Construct the ReplaceSigningPublicKey payload.
    replace_key_payload = transactions_pb2.ReplaceSigningPublicKey(
        key_slot=target_key_slot,
        new_public_key=target_public_key,
        new_key_format=transactions_pb2.KEY_FORMAT_PEM_EC_P256_SHA256,
    )

    # Construct the ClientTransaction with the required `network` field.
    client_tx = types_pb2.ClientTransaction(
        sender_id=account_id,
        sequence_number=seq_num,
        network=client.target_env,
        replace_signing_public_key_transaction=replace_key_payload,
    )

    # Sign the transaction with the designated signing KMS key.
    signature = client.sign_transaction(signing_kms_key_name, client_tx)

    signed_tx = types_pb2.SignedTransaction(
        serialized_client_transaction=client_tx.SerializeToString(),
        sender_signature=signature,
        sender_signing_key_slot=signing_key_slot,
    )

    # Submit the transaction to the ledger.
    print("Submitting ReplaceSigningPublicKey transaction...")
    submit_response = client.submit_transaction(endpoint_path, signed_tx)
    tx_digest = submit_response.transaction_digest_hex
    print(f"Transaction submitted. Digest: {tx_digest}")

    # Poll the transaction state until it is finalized.
    client.poll_transaction_finalized(endpoint_path, tx_digest)
    return tx_digest


def execute_remove_key(
    client: client_utils.GCULClient,
    endpoint_path: str,
    account_id: str,
    seq_num: int,
    signing_kms_key_name: str,
    signing_key_slot: common_pb2.KeySlot,
    target_key_slot: common_pb2.KeySlot,
) -> str:
    """Constructs, signs, and submits a RemoveSigningPublicKey transaction."""
    # Construct the RemoveSigningPublicKey payload.
    remove_key_payload = transactions_pb2.RemoveSigningPublicKey(
        key_slot=target_key_slot
    )

    # Construct the ClientTransaction with the required `network` field.
    client_tx = types_pb2.ClientTransaction(
        sender_id=account_id,
        sequence_number=seq_num,
        network=client.target_env,
        remove_signing_public_key_transaction=remove_key_payload,
    )

    # Sign the transaction with the designated signing KMS key.
    signature = client.sign_transaction(signing_kms_key_name, client_tx)

    signed_tx = types_pb2.SignedTransaction(
        serialized_client_transaction=client_tx.SerializeToString(),
        sender_signature=signature,
        sender_signing_key_slot=signing_key_slot,
    )

    # Submit the transaction to the ledger.
    print("Submitting RemoveSigningPublicKey transaction...")
    submit_response = client.submit_transaction(endpoint_path, signed_tx)
    tx_digest = submit_response.transaction_digest_hex
    print(f"Transaction submitted. Digest: {tx_digest}")

    # Poll the transaction state until it is finalized.
    client.poll_transaction_finalized(endpoint_path, tx_digest)
    return tx_digest


def main() -> str | None:
    parser = argparse.ArgumentParser(
        description=(
            "Rotate the primary signing public key of an account on the Google"
            " Cloud Universal Ledger (GCUL)."
        )
    )
    parser.add_argument(
        "user_account_id",
        help="The account ID of the user undergoing key rotation.",
    )
    parser.add_argument(
        "current_kms_key_name",
        help="The current Cloud KMS key version resource name.",
    )
    parser.add_argument(
        "new_kms_key_name",
        help="The new Cloud KMS key version resource name to rotate to.",
    )
    args = parser.parse_args()

    user_account_id = args.user_account_id
    current_kms_key_name = args.current_kms_key_name
    new_kms_key_name = args.new_kms_key_name

    try:
        with client_utils.GCULClient() as client:
            # Discover the active ledger endpoint.
            try:
                endpoint_path = get_active_endpoint(client)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to discover endpoints: {exc}"

            # Query initial account state.
            try:
                seq_num, initial_pub_key = get_account_info(
                    client, endpoint_path, user_account_id
                )
                fingerprint = get_key_fingerprint(initial_pub_key)
                print(f"Current public key fingerprint: {fingerprint}\n")
            except grpc.RpcError as exc:
                return (
                    f"Failed to query account: {exc.code().name}:"
                    f" {exc.details()}"
                )

            # 1. Rotate key from CURRENT to NEW.
            # Step 1: Add the new key to the ALTERNATE slot.
            # Signed by the current key in the PRIMARY slot.
            print("\nStep 1: Adding the new key to the ALTERNATE slot...")
            try:
                execute_replace_key(
                    client=client,
                    endpoint_path=endpoint_path,
                    account_id=user_account_id,
                    seq_num=seq_num,
                    signing_kms_key_name=current_kms_key_name,
                    signing_key_slot=common_pb2.KEY_SLOT_PRIMARY,
                    target_key_slot=common_pb2.KEY_SLOT_ALTERNATE,
                    target_kms_key_name=new_kms_key_name,
                )
                print("Step 1 successfully finalized.\n")
            except Exception as exc:  # noqa: BLE001
                return (
                    f"Failed during Step 1 (adding new key to ALTERNATE): {exc}"
                )

            # Step 2: Replace the PRIMARY slot key with the new key.
            # Signed by the new key in the ALTERNATE slot.
            print("Step 2: Replacing the PRIMARY key with the new key...")
            try:
                seq_num, _ = get_account_info(
                    client, endpoint_path, user_account_id
                )
                print(f"Latest sequence number: {seq_num}")
                execute_replace_key(
                    client=client,
                    endpoint_path=endpoint_path,
                    account_id=user_account_id,
                    seq_num=seq_num,
                    signing_kms_key_name=new_kms_key_name,
                    signing_key_slot=common_pb2.KEY_SLOT_ALTERNATE,
                    target_key_slot=common_pb2.KEY_SLOT_PRIMARY,
                    target_kms_key_name=new_kms_key_name,
                )
                print("Step 2 successfully finalized.\n")
            except Exception as exc:  # noqa: BLE001
                return f"Failed during Step 2 (replacing PRIMARY key): {exc}"

            # Step 3: Remove the new key from the ALTERNATE slot (cleanup).
            # Signed by the new key in the PRIMARY slot.
            print("Step 3: Removing the new key from the ALTERNATE slot...")
            try:
                seq_num, _ = get_account_info(
                    client, endpoint_path, user_account_id
                )
                print(f"Latest sequence number: {seq_num}")
                execute_remove_key(
                    client=client,
                    endpoint_path=endpoint_path,
                    account_id=user_account_id,
                    seq_num=seq_num,
                    signing_kms_key_name=new_kms_key_name,
                    signing_key_slot=common_pb2.KEY_SLOT_PRIMARY,
                    target_key_slot=common_pb2.KEY_SLOT_ALTERNATE,
                )
                print("Step 3 successfully finalized.\n")
            except Exception as exc:  # noqa: BLE001
                return f"Failed during Step 3 (removing ALTERNATE key): {exc}"

            # 2. Verify key update on-ledger.
            print("Verifying key update on-ledger...")
            try:
                _, updated_pub_key = get_account_info(
                    client, endpoint_path, user_account_id
                )
                fingerprint = get_key_fingerprint(updated_pub_key)
                print(f"Updated public key fingerprint: {fingerprint}\n")

                # Verify the key actually changed to the new key
                new_pub_key_expected = client.get_public_key_pem(
                    new_kms_key_name
                )
                if updated_pub_key != new_pub_key_expected:
                    return (
                        "Error: The public key on-ledger does not match the"
                        " expected new key!"
                    )
            except grpc.RpcError as exc:
                return (
                    f"Failed to query account: {exc.code().name}:"
                    f" {exc.details()}"
                )

            print("Key rotation demonstration completed successfully!")

    except ValueError as exc:
        return str(exc)


if __name__ == "__main__":
    sys.exit(main())
