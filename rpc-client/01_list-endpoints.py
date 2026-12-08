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

"""01_list-endpoints.py

This example demonstrates how to list active network endpoints for the Google
Cloud Universal Ledger (GCUL) in a specific region.

To run this script:
    python rpc-client/01_list-endpoints.py

Expected Output:
    Found the following endpoints:
    - projects/my-gcp-project/locations/us-central1/endpoints/integration-testing
"""

import sys

import client_utils
import grpc


def main() -> str | None:
    try:
        with client_utils.GCULClient() as client:
            # Parent location for GCUL network endpoints.
            parent = f"projects/{client.project_id}/locations/{client.region}"

            # Make the gRPC call via the sample client wrapper.
            try:
                response = client.list_endpoints(parent=parent)
            except grpc.RpcError as exc:
                return f"{exc.code().name}: {exc.details()}"

            if not response.endpoints:
                return f"No endpoints found under: {parent}"

            print("Found the following endpoints:")
            for endpoint in response.endpoints:
                print("-", endpoint.name)
    except ValueError as exc:
        return str(exc)


if __name__ == "__main__":
    sys.exit(main())
