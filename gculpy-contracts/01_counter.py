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
01_counter.py

This example demonstrates a simple programmable contract implementing a counter on the
Google Cloud Universal Ledger (GCUL). It defines a Counter contract with a
single integer state variable and a method to increment it.

Note: Programmable contracts are executed on-ledger within the GCUL runtime environment
under consensus. They are not executed directly as local standalone scripts.
Programmable contracts are an experimental feature supported on the
`integration-testing` network and compiled using the GCULpy compiler image:
    docker run --rm -v "$(pwd):/workspace" \
        us-docker.pkg.dev/gcul-artifacts/images/client/gculpyc:stable \
        --source_file=/workspace/gculpy-contracts/01_counter.py \
        --output_file=/workspace/01_counter.bin
"""

import gcul


class Counter(gcul.Contract):
    """Example counter programmable contract managed by the GCUL runtime.

    In this example, `Counter` inherits from `gcul.Contract`, which registers it
    with the GCUL runtime to manage its state on the ledger.
    """

    # The ledger automatically persists the state of this variable.
    # Any transaction that calls a method modifying this state will result in a
    # state transition that is cryptographically recorded and verified by the
    # network.
    value: int

    def __init__(self) -> None:
        """Initializes the contract's persistent state when deployed to the ledger.

        In this example, `self.value` is explicitly initialized in `__init__`.
        GCULpy requires all contract fields declared on the class to be
        explicitly initialized in `__init__` so the contract's on-ledger
        state is initialized at deployment time.
        """
        self.value = 0

    def increment(self) -> None:
        """Increments the counter value by 1.

        This method modifies the contract's state. When a client invokes this
        method, the transaction is processed by the ledger nodes, and once
        consensus is reached, the updated state is committed to the immutable
        ledger.
        """
        self.value += 1
