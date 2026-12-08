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
This sample demonstrates a reference API Gateway for a Bank back-office.
It exposes internal REST/JSON endpoints and translates them into GCUL RPC
messages, signing them remotely via Google Cloud KMS.

This example is an API skeleton. Everything a gateway needs beyond the GCUL
call itself (authentication, authorization, rate limiting, retries with
backoff, idempotency keys, auditing) is out of scope here.

Run the example with:
    python 07_middleware.py \
        --account-id 1:TKN:EUR:00z74HpCV8BUwrZMEMXygvWhejsJQhxAkbLg1aGvPJMc0 \
        --kms-key projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1

Expected output:
    INFO:     Uvicorn running on http://127.0.0.1:8888 (Press CTRL+C to quit)
"""

import argparse
from enum import Enum
import logging
import sys

import client_utils
from fastapi import FastAPI
from fastapi import File
from fastapi import Form
from fastapi import HTTPException
from fastapi import Path
from fastapi import Request
from fastapi import Response
from fastapi import UploadFile
import google.auth
from google.auth.exceptions import DefaultCredentialsError
from google.auth.exceptions import RefreshError
import google.auth.transport.requests
from google.cloud.universalledger.v1 import accounts_pb2
from google.cloud.universalledger.v1 import common_pb2
from google.cloud.universalledger.v1 import transactions_pb2
from google.cloud.universalledger.v1 import types_pb2
from google.protobuf.json_format import MessageToDict
import grpc
import uvicorn

logger = logging.getLogger(__name__)


class LedgerRole(str, Enum):
    ROLE_PAYER = "ROLE_PAYER"
    ROLE_RECEIVER = "ROLE_RECEIVER"
    ROLE_CONTRACT_CREATOR = "ROLE_CONTRACT_CREATOR"
    ROLE_CONTRACT_PARTICIPANT = "ROLE_CONTRACT_PARTICIPANT"


app = FastAPI(
    title="GCUL Bank API Gateway",
    description=(
        "Translates REST calls from a bank back-office into GCUL"
        " transactions.\n\n**Example code**, provided as-is, without support or"
        " warranty."
    ),
    version="1.0.0",
    license_info={
        "name": "Apache 2.0",
        "url": "https://www.apache.org/licenses/LICENSE-2.0",
    },
)

TRANSACTION_RESPONSES = {
    200: {"description": "The finalized transaction certificate."},
    400: {
        "description": (
            "The ledger rejected the transaction, for example because the"
            " sender is not allowed to perform it or the sequence number was"
            " already used."
        )
    },
    500: {
        "description": (
            "The gateway failed before the ledger accepted the transaction."
        )
    },
}

QUERY_RESPONSES = {
    200: {"description": "The account record."},
    400: {
        "description": (
            "The ledger rejected the query, for example because no such account"
            " exists."
        )
    },
    500: {"description": "The gateway could not complete the query."},
}

# Submitted as a string so the field can be left blank: Swagger UI pre-fills
# integer inputs with 0, which is itself a valid sequence number. For the same
# reason this description carries no `examples`.
SEQUENCE_NUMBER_DESCRIPTION = (
    "The sender's next sequence number, a counter incrementing by one per "
    "transaction. Leave empty to read it from the ledger (*retries may then "
    "execute twice*)."
)

_build_openapi = app.openapi


def publish_openapi() -> dict:
    """Marks `roles` as required, which drops Swagger UI's empty "--" option."""
    schema = _build_openapi()
    for body_schema in schema.get("components", {}).get("schemas", {}).values():
        if "roles" in body_schema.get("properties", {}):
            required = body_schema.setdefault("required", [])
            if "roles" not in required:
                required.append("roles")

    return schema


app.openapi = publish_openapi


def get_active_endpoint(client: client_utils.GCULClient) -> str:
    """Returns the endpoint resource matching the configured environment.

    In this example, endpoint selection is composed in the caller on top of
    `GCULClient.list_endpoints()`.
    """
    response = client.list_endpoints()
    suffix = f"/endpoints/{client.target_env}"
    for endpoint in response.endpoints:
        if endpoint.name.endswith(suffix):
            return endpoint.name
    raise RuntimeError(
        f"GCUL endpoint '{client.target_env}' not found in region "
        f"'{client.region}' for project '{client.project_id}'."
    )


def parse_sequence_number(raw: str) -> int | None:
    """Parses the sequence number field, or returns None if it was left blank.

    None means: resolve it from the ledger.
    """
    if not raw or not raw.strip():
        return None
    try:
        return int(raw)
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"sequence_number must be an integer or empty, got {raw!r}",
        ) from None


# Without an explicit encoding, Swagger UI submits the selected roles as one
# comma-joined value instead of one form part per role.
ROLES_FORM_ENCODING = {
    "requestBody": {
        "content": {
            "multipart/form-data": {
                "encoding": {"roles": {"style": "form", "explode": True}}
            }
        }
    }
}


@app.get(
    "/api/v1/onboarding/public-key",
    response_class=Response,
    responses={
        200: {
            "content": {
                "application/x-pem-file": {
                    "example": (
                        "-----BEGIN PUBLIC KEY-----\n"
                        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENhNVXfF1ZBvnsNMl"
                        "C7/OBqx3Lc3S\n"
                        "ZNMoj8+lDxCFpnmWEIiu30Ui088oxaw4whgBPrvt//16YHtiktJI"
                        "TSO9hg==\n"
                        "-----END PUBLIC KEY-----"
                    )
                }
            },
            "description": "Returns the PEM encoded public key.",
        }
    },
)
def get_public_key(request: Request):
    """Returns the configured Cloud KMS signing key as a PEM encoded EC P-256 public key.

    This is the key the ledger verifies this sender's signatures against.
    """
    try:
        kms_key_location = request.app.state.kms_key
        # Retrieve the public key PEM from Cloud KMS via GCULClient.
        with client_utils.GCULClient() as client:
            pem_bytes = client.get_public_key_pem(kms_key_location)
        public_key_pem = pem_bytes.decode("utf-8")

        return Response(
            content=public_key_pem,
            media_type="application/x-pem-file",
            headers={
                "Content-Disposition": "attachment; filename=public_key.pem"
            },
        )
    except Exception as e:
        logger.error(
            "Error serving public key endpoint for %s: %s",
            request.app.state.kms_key,
            e,
        )
        # Fail close, do not leak error details
        raise HTTPException(
            status_code=500,
            detail="Internal Server Error: Failed to retrieve KMS key",
        ) from e


def format_transaction_response(cert: types_pb2.TransactionCertificate) -> dict:
    """Serializes the transaction certificate to JSON.

    A newly created account ID is reported in the certificate's events.
    """
    return MessageToDict(
        cert,
        preserving_proto_field_name=True,
        always_print_fields_with_no_presence=True,
    )


def submit_client_transaction(
    req: Request, sequence_number: int | None, **payload
) -> dict:
    """Builds, signs and submits a ClientTransaction, then waits for finalization.

    `payload` carries exactly one of the ClientTransaction payload fields, for
    instance `deactivate_account_transaction=...`.
    """
    with client_utils.GCULClient() as client:
        active_endpoint = get_active_endpoint(client)

        # Every transaction is signed with the single --account-id / --kms-key
        # identity this process was started with, whatever kind of account that
        # is. We deliberately do not check its type or roles here: the ledger
        # rejects operations the entity is not authorised to perform.
        sender_kms_key = req.app.state.kms_key
        sender_account_id = req.app.state.account_id

        if sequence_number is None:
            account_response = client.query_account(
                active_endpoint, sender_account_id
            )
            sequence_number = account_response.account.sequence_number

        # `network` is required on every ClientTransaction to bind the signed
        # payload to the target ledger network.
        client_tx = types_pb2.ClientTransaction(
            sender_id=sender_account_id,
            sequence_number=sequence_number,
            network=client.target_env,
            **payload,
        )

        signature = client.sign_transaction(sender_kms_key, client_tx)

        signed_tx = types_pb2.SignedTransaction(
            serialized_client_transaction=client_tx.SerializeToString(),
            sender_signature=signature,
        )

        submit_response = client.submit_transaction(active_endpoint, signed_tx)
        tx_digest = submit_response.transaction_digest_hex

        # Submission only means the transaction was accepted into a round. We
        # poll until consensus finalizes it so callers get the settled outcome.
        cert = client.poll_transaction_finalized(active_endpoint, tx_digest)
        return format_transaction_response(cert)


@app.post(
    "/api/v1/accounts/create",
    responses=TRANSACTION_RESPONSES,
    openapi_extra=ROLES_FORM_ENCODING,
)
def create_account(
    req: Request,
    public_key_pem: UploadFile = File(  # noqa: B008
        ...,
        description=(
            "PEM file holding the EC P-256 public key of the **new** account "
            "owner, not of the sender"
        ),
    ),
    # GCUL caps account_comment at 128 characters and account IDs at 60.
    user_id: str = Form(
        "",
        max_length=128,
        description=(
            "Back-office user ID. Stored in the ledger's `account_comment` "
            "field, where it is immutable"
        ),
        examples=["UJR0GYDDID11XO18AIF76F9EHPQDO2P9"],
    ),
    roles: list[LedgerRole] = Form(  # noqa: B008
        [],
        description=(
            "GCUL roles to grant. Pre-selected with what a payment wallet "
            "needs; submit none for an account without roles"
        ),
        json_schema_extra={"default": ["ROLE_PAYER", "ROLE_RECEIVER"]},
    ),
    sequence_number: str = Form("", description=SEQUENCE_NUMBER_DESCRIPTION),
):
    """Creates a client or user wallet on the ledger.

    The uploaded PEM is the new wallet's public key, not a signing key. The
    sender must be an account manager.
    """
    try:
        # Reading through the synchronous .file handle keeps this a plain `def`
        # endpoint, so the blocking gRPC calls below stay on the threadpool
        # rather than stalling the event loop.
        create_account_payload = transactions_pb2.CreateAccount(
            public_key=public_key_pem.file.read(),
            key_format=transactions_pb2.KEY_FORMAT_PEM_EC_P256_SHA256,
            roles=[getattr(accounts_pb2, r.value) for r in roles],
            # Passing None leaves the field unset rather than writing an empty
            # comment to the ledger.
            account_comment=user_id or None,
        )
        return submit_client_transaction(
            req,
            parse_sequence_number(sequence_number),
            create_account_transaction=create_account_payload,
        )

    except HTTPException:
        # Already a deliberate client-facing error (e.g. an unparsable sequence
        # number); let it through instead of masking it as a 500 below.
        raise
    except grpc.RpcError as e:
        logger.error("gRPC Error: %s", e.details())
        raise HTTPException(
            status_code=400, detail=f"Ledger Error: {e.details()}"
        ) from e
    except Exception as e:
        logger.error("Error creating account: %s", e)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.get("/api/v1/accounts/{account_id}", responses=QUERY_RESPONSES)
def query_account(
    req: Request,
    account_id: str = Path(
        ...,
        max_length=60,
        description="ID of the account to look up",
        examples=["1:USR:EUR:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae"],
    ),
):
    """Returns an account record from the ledger via QueryData, serialized as received."""
    try:
        with client_utils.GCULClient() as client:
            active_endpoint = get_active_endpoint(client)

            # Sign the AccountQuery with the gateway's configured identity so
            # sensitive fields (such as balances for accounts managed or owned
            # by this sender) are returned unredacted when authorized.
            account_response = client.query_account(
                active_endpoint,
                account_id,
                sender_id=req.app.state.account_id,
                kms_key_name=req.app.state.kms_key,
            )

            # always_print_fields_with_no_presence keeps proto3 defaults in the
            # JSON; without it a zero balance would be omitted entirely.
            return MessageToDict(
                account_response,
                preserving_proto_field_name=True,
                always_print_fields_with_no_presence=True,
            )

    except HTTPException:
        # Already a deliberate client-facing error (e.g. an unparsable sequence
        # number); let it through instead of masking it as a 500 below.
        raise
    except grpc.RpcError as e:
        logger.error("gRPC Error: %s", e.details())
        raise HTTPException(
            status_code=400, detail=f"Ledger Error: {e.details()}"
        ) from e
    except Exception as e:
        logger.error("Error querying account: %s", e)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/api/v1/accounts/{account_id}/deactivate", responses=TRANSACTION_RESPONSES
)
def deactivate_account(
    req: Request,
    account_id: str = Path(
        ...,
        max_length=60,
        description="ID of the account to deactivate",
        examples=["1:USR:EUR:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae"],
    ),
    sequence_number: str = Form("", description=SEQUENCE_NUMBER_DESCRIPTION),
):
    """Suspends sending and receiving for an account.

    The sender must be the account's account manager.
    """
    try:
        # Deactivation is ledger state, not a local flag: once finalized every
        # node rejects transfers involving this wallet.
        deactivate_payload = transactions_pb2.DeactivateAccount(
            account_id=account_id
        )
        return submit_client_transaction(
            req,
            parse_sequence_number(sequence_number),
            deactivate_account_transaction=deactivate_payload,
        )

    except HTTPException:
        # Already a deliberate client-facing error (e.g. an unparsable sequence
        # number); let it through instead of masking it as a 500 below.
        raise
    except grpc.RpcError as e:
        logger.error("gRPC Error: %s", e.details())
        raise HTTPException(
            status_code=400, detail=f"Ledger Error: {e.details()}"
        ) from e
    except Exception as e:
        logger.error("Error deactivating account: %s", e)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post(
    "/api/v1/accounts/{account_id}/activate", responses=TRANSACTION_RESPONSES
)
def activate_account(
    req: Request,
    account_id: str = Path(
        ...,
        max_length=60,
        description="ID of the account to activate",
        examples=["1:USR:EUR:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae"],
    ),
    sequence_number: str = Form("", description=SEQUENCE_NUMBER_DESCRIPTION),
):
    """Restores transacting privileges for a suspended account.

    The sender must be the account's account manager.
    """
    try:
        activate_payload = transactions_pb2.ActivateAccount(
            account_id=account_id
        )
        return submit_client_transaction(
            req,
            parse_sequence_number(sequence_number),
            activate_account_transaction=activate_payload,
        )

    except HTTPException:
        # Already a deliberate client-facing error (e.g. an unparsable sequence
        # number); let it through instead of masking it as a 500 below.
        raise
    except grpc.RpcError as e:
        logger.error("gRPC Error: %s", e.details())
        raise HTTPException(
            status_code=400, detail=f"Ledger Error: {e.details()}"
        ) from e
    except Exception as e:
        logger.error("Error activating account: %s", e)
        raise HTTPException(status_code=500, detail=str(e)) from e


@app.post("/api/v1/transfer", responses=TRANSACTION_RESPONSES)
def execute_transfer(
    req: Request,
    beneficiary_account_id: str = Form(
        ...,
        max_length=60,
        description=(
            "ID of the receiving account, which must hold `ROLE_RECEIVER`"
        ),
        examples=["1:USR:EUR:014Ww3xawM4YbjXhfNvZfQLA5bkherKVMWwPfDe45ypae"],
    ),
    amount: int = Form(
        ...,
        gt=0,
        description=(
            "Amount in **minor units** of the sender's currency (ISO 4217), so"
            " 25000 is EUR 250.00. Yen and other currencies without a minor"
            " unit are counted whole."
        ),
        examples=[25000],
    ),
    sequence_number: str = Form("", description=SEQUENCE_NUMBER_DESCRIPTION),
):
    """Sends Instrument from the configured sender account to a beneficiary.

    Only the beneficiary is named; the payer is the `--account-id` this gateway
    runs as, which must be a user account holding `ROLE_PAYER`.
    """
    try:
        transfer_payload = transactions_pb2.Transfer(
            beneficiary_id=beneficiary_account_id,
            amount=common_pb2.CurrencyValue(value=amount),
        )
        return submit_client_transaction(
            req,
            parse_sequence_number(sequence_number),
            transfer_transaction=transfer_payload,
        )

    except HTTPException:
        # Already a deliberate client-facing error (e.g. an unparsable sequence
        # number); let it through instead of masking it as a 500 below.
        raise
    except grpc.RpcError as e:
        logger.error("gRPC Error: %s", e.details())
        raise HTTPException(
            status_code=400, detail=f"Ledger Error: {e.details()}"
        ) from e
    except Exception as e:
        logger.error("Error executing transfer: %s", e)
        raise HTTPException(status_code=500, detail=str(e)) from e


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GCUL Bank API Gateway")
    parser.add_argument(
        "--account-id",
        type=str,
        required=True,
        help="The GCUL Account ID to use as sender for transactions.",
    )
    parser.add_argument(
        "--kms-key",
        type=str,
        required=True,
        help="Google Cloud KMS key version resource name for signing.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8888,
        help="Port to serve the API Gateway on (default: 8888).",
    )
    args = parser.parse_args()

    # Sanity check for Google Cloud Credentials
    try:
        credentials, project = google.auth.default()
        credentials.refresh(google.auth.transport.requests.Request())
    except (DefaultCredentialsError, RefreshError) as e:
        logger.warning("=" * 80)
        logger.warning(
            "\033[1;31mWARNING: Google Cloud Credentials not found or"
            " invalid!\033[0m"
        )
        logger.warning("Detail: %s", e)
        logger.warning(
            "This API Gateway requires KMS access. Please authenticate using"
            " one of:"
        )
        logger.warning("  - gcloud auth application-default login")
        logger.warning(
            "  - GOOGLE_APPLICATION_CREDENTIALS environment variable"
        )
        logger.warning(
            "  - Attached Compute Engine / Workload Identity Service Account"
        )
        logger.warning("=" * 80)
        sys.exit(1)

    app.state.account_id = args.account_id
    app.state.kms_key = args.kms_key
    uvicorn.run(app, host="127.0.0.1", port=args.port)
