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
06_rotate_key.py

In this example, we demonstrate how to rotate the signing public key of an
account on the Google Cloud Universal Ledger (GCUL) between any GCUL-supported
Cloud KMS key types (such as classical EC P-256 `KEY_FORMAT_PEM_EC_P256_SHA256`
and post-quantum ML-DSA-44 / ML-DSA-65 `KEY_FORMAT_PEM_ML_DSA44` /
`KEY_FORMAT_PEM_ML_DSA65`).

To prevent accidental lockouts, GCUL enforces that a key replacement or removal
transaction must be signed by a key slot other than the one being modified.
After inspecting both Cloud KMS keys to resolve the target GCUL `KeyFormat`,
this example rotates an account's primary key across the PRIMARY and ALTERNATE
key slots in four steps:

1. Add the new key (with its resolved `KeyFormat`) to the ALTERNATE slot
   (signed by the CURRENT key in the PRIMARY slot).
2. Replace the PRIMARY slot with the new key (signed by the NEW key in the
   ALTERNATE slot).
3. Remove the temporary key from the ALTERNATE slot to clean up (signed by the
   NEW key in the PRIMARY slot).
4. Verify that the PRIMARY key stored on-ledger matches the new key's PEM.

Note: All three rotation transactions above are only required if you want the
new key to remain recorded in the PRIMARY slot. If your client tracks which key
slot is currently active, a shorter two-transaction rotation is sufficient: add
the new key to ALTERNATE (signed by PRIMARY), then remove PRIMARY (signed by
ALTERNATE), and sign subsequent transactions using the ALTERNATE slot.

To run this script:
    python rpc-client/06_rotate_key.py <user_account_id> <current_kms_key_name> <new_kms_key_name>

Example (rotating from EC P-256 to ML-DSA-65):
    python rpc-client/06_rotate_key.py \
        1:USR:USD:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae \
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1 \
        projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-ml-dsa65-key/cryptoKeyVersions/1

Expected Output:
    Discovering active endpoints in region 'us-central1'...
    Using active endpoint: projects/my-gcp-project/locations/us-central1/endpoints/integration-testing
    Inspecting Cloud KMS key algorithms...
    Rotating key: EC_SIGN_P256_SHA256 -> PQ_SIGN_ML_DSA_65 (KEY_FORMAT_PEM_ML_DSA65)
    Querying account '1:USR:USD:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae'...
    Current public key fingerprint: 3a7bd3e2360a3d29

    Step 1: Adding the new key to the ALTERNATE slot...
    Step 1 successfully finalized.

    Step 2: Replacing the PRIMARY key with the new key...
    Step 2 successfully finalized.

    Step 3: Removing the new key from the ALTERNATE slot...
    Step 3 successfully finalized.

    Step 4: Verifying key update on-ledger...
    Updated public key fingerprint: 9f86d081884c7d65

    Key rotation demonstration completed successfully!
"""

import argparse
import hashlib
import sys

import client_utils
from google.cloud import kms
from google.cloud.universalledger.v1 import common_pb2
from google.cloud.universalledger.v1 import transactions_pb2
from google.cloud.universalledger.v1 import types_pb2
import grpc

_KMS_ALGORITHM = kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm

# Maps Cloud KMS signing algorithms to the corresponding GCUL PEM KeyFormat
# accepted by ReplaceSigningPublicKey transactions.
_KMS_TO_GCUL_KEY_FORMAT: dict[
    kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm,
    transactions_pb2.KeyFormat,
] = {
    _KMS_ALGORITHM.EC_SIGN_P256_SHA256: (
        transactions_pb2.KEY_FORMAT_PEM_EC_P256_SHA256
    ),
    _KMS_ALGORITHM.PQ_SIGN_ML_DSA_44: (
        transactions_pb2.KEY_FORMAT_PEM_ML_DSA44
    ),
    _KMS_ALGORITHM.PQ_SIGN_ML_DSA_65: (
        transactions_pb2.KEY_FORMAT_PEM_ML_DSA65
    ),
}


def resolve_gcul_key_format(
    algorithm: kms.CryptoKeyVersion.CryptoKeyVersionAlgorithm,
) -> transactions_pb2.KeyFormat:
    """Maps a Cloud KMS signing algorithm to its corresponding GCUL KeyFormat.

    In this example, resolving the KeyFormat dynamically allows rotating
    between any GCUL-supported classical or post-quantum key types.
    """
    if algorithm not in _KMS_TO_GCUL_KEY_FORMAT:
        supported = ", ".join(alg.name for alg in _KMS_TO_GCUL_KEY_FORMAT)
        raise ValueError(
            f"Unsupported Cloud KMS key algorithm '{algorithm.name}'. "
            f"Supported GCUL key algorithms: {supported}."
        )
    return _KMS_TO_GCUL_KEY_FORMAT[algorithm]


def resolve_rotation_key_format(
    client: client_utils.GCULClient,
    current_kms_key_name: str,
    new_kms_key_name: str,
) -> transactions_pb2.KeyFormat:
    """Validates both Cloud KMS keys and returns the target GCUL KeyFormat.

    In this example, we inspect both Cloud KMS key algorithms before submitting
    any transaction so unsupported keys fail fast rather than leaving the
    ALTERNATE key slot populated mid-rotation.
    """
    print("Inspecting Cloud KMS key algorithms...")
    current_algorithm = client.get_key_algorithm(current_kms_key_name)
    resolve_gcul_key_format(current_algorithm)

    new_algorithm = client.get_key_algorithm(new_kms_key_name)
    new_key_format = resolve_gcul_key_format(new_algorithm)
    format_name = transactions_pb2.KeyFormat.Name(new_key_format)
    print(
        f"Rotating key: {current_algorithm.name} -> {new_algorithm.name}"
        f" ({format_name})"
    )
    return new_key_format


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
    """Queries an account's sequence number and public key via QueryData."""
    print(f"Querying account '{account_id}'...")
    # In this example, sequence_number and public_key are public account fields,
    # so an anonymous QueryData request is sufficient.
    account_response = client.query_account(endpoint_path, account_id)
    return (
        account_response.account.sequence_number,
        account_response.account.public_key,
    )


def get_key_fingerprint(pub_key: bytes) -> str:
    """Generates a short SHA-256 fingerprint for easy public key comparison."""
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
    new_key_format: transactions_pb2.KeyFormat | None = None,
) -> str:
    """Constructs, signs, and submits a ReplaceSigningPublicKey transaction.

    In this example, `target_kms_key_name` supplies the PEM public key to place
    into `target_key_slot`, while `signing_kms_key_name` authorizes the
    transaction from the opposite key slot (`signing_key_slot`). If
    `new_key_format` is omitted, it is derived from the target Cloud KMS key's
    configured algorithm.
    """
    if new_key_format is None:
        target_algorithm = client.get_key_algorithm(target_kms_key_name)
        new_key_format = resolve_gcul_key_format(target_algorithm)

    # Retrieve the target public key PEM bytes from Cloud KMS.
    print(
        "Retrieving target public key from Cloud KMS"
        f" ({target_kms_key_name})..."
    )
    target_public_key = client.get_public_key_pem(target_kms_key_name)

    # Construct the ReplaceSigningPublicKey payload with the target key's
    # resolved GCUL KeyFormat.
    replace_key_payload = transactions_pb2.ReplaceSigningPublicKey(
        key_slot=target_key_slot,
        new_public_key=target_public_key,
        new_key_format=new_key_format,
    )

    # Construct the ClientTransaction with the required `network` field to
    # prevent cross-network replay attacks.
    client_tx = types_pb2.ClientTransaction(
        sender_id=account_id,
        sequence_number=seq_num,
        network=client.target_env,
        replace_signing_public_key_transaction=replace_key_payload,
    )

    # Sign the transaction with the designated Cloud KMS key.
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

    # Construct the ClientTransaction with the required `network` field to
    # prevent cross-network replay attacks.
    client_tx = types_pb2.ClientTransaction(
        sender_id=account_id,
        sequence_number=seq_num,
        network=client.target_env,
        remove_signing_public_key_transaction=remove_key_payload,
    )

    # Sign the transaction with the designated Cloud KMS key.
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
            " Cloud Universal Ledger (GCUL) across any GCUL-supported Cloud"
            " KMS key types (such as EC P-256, ML-DSA-44, and ML-DSA-65)."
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

            # Inspect both KMS keys and resolve the target GCUL KeyFormat
            # before mutating ledger key slots.
            try:
                new_key_format = resolve_rotation_key_format(
                    client, current_kms_key_name, new_kms_key_name
                )
            except ValueError as exc:
                return str(exc)
            except Exception as exc:  # noqa: BLE001
                return f"Failed to inspect Cloud KMS keys: {exc}"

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

            # Rotate key from CURRENT to NEW.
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
                    new_key_format=new_key_format,
                )
                print("Step 1 successfully finalized.\n")
            except Exception as exc:  # noqa: BLE001
                return (
                    f"Failed during Step 1 (adding new key to ALTERNATE): {exc}"
                )

            # Step 2: Replace the PRIMARY slot key with the new key.
            # Signed by the new key now active in the ALTERNATE slot.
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
                    new_key_format=new_key_format,
                )
                print("Step 2 successfully finalized.\n")
            except Exception as exc:  # noqa: BLE001
                return f"Failed during Step 2 (replacing PRIMARY key): {exc}"

            # Step 3: Remove the new key from the ALTERNATE slot (cleanup).
            # Signed by the new key in the PRIMARY slot, which also confirms
            # on-ledger verification using the promoted PRIMARY key.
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

            # Step 4: Verify key update on-ledger.
            print("Step 4: Verifying key update on-ledger...")
            try:
                _, updated_pub_key = get_account_info(
                    client, endpoint_path, user_account_id
                )
                fingerprint = get_key_fingerprint(updated_pub_key)
                print(f"Updated public key fingerprint: {fingerprint}\n")

                # Verify the on-ledger PRIMARY key matches the expected PEM.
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
