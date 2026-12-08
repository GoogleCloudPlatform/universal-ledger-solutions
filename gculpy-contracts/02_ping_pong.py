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
02_ping_pong.py

This example demonstrates a two-player Ping Pong programmable contract on the Google
Cloud Universal Ledger (GCUL). It defines a PingPong contract where an opponent
accepts the game and the two players alternate between ping and pong turns until
a target rally count is reached.

Note: Programmable contracts are executed on-ledger within the GCUL runtime environment
under consensus. They are not executed directly as local standalone scripts.
Programmable contracts are an experimental feature supported on the
`integration-testing` network and compiled using the GCULpy compiler image:
    docker run --rm -v "$(pwd):/workspace" \
        us-docker.pkg.dev/gcul-artifacts/images/client/gculpyc:stable \
        --source_file=/workspace/gculpy-contracts/02_ping_pong.py \
        --output_file=/workspace/02_ping_pong.bin
"""

import gcul


class PingPong(gcul.Contract):
    """Implements a two-player Ping Pong state machine on GCUL.

    In this example, `PingPong` enforces a strict turn-based rally between the
    contract creator (`player_one`) and a named opponent (`player_two`) until
    `target_count` ping-pong exchanges are completed.

    Attributes:
        player_one: Account that deployed the contract and calls `ping`.
        player_two: Named opponent account that accepts the game and calls
            `pong`.
        target_count: Number of completed ping-pong rallies required to finish
            the game.
        current_count: Number of completed rallies recorded on-ledger so far.
        phase: Active state-machine phase (`'WAITING_FOR_ACCEPT'`,
            `'PLAYER_ONE_PING'`, `'PLAYER_TWO_PONG'`, or `'FINISHED'`).
    """

    # Client transactions arrive asynchronously, so persisting participant
    # identities and the active turn phase in world state lets validators
    # reject unauthorized callers and out-of-order moves.
    player_one: gcul.Account
    player_two: gcul.Account
    target_count: int
    current_count: int
    phase: str

    def __init__(self, target_count: int, opponent: gcul.Account) -> None:
        """Initializes the Ping Pong game and awaits opponent acceptance.

        Records `gcul.caller` as Player 1 and sets the initial phase to
        `'WAITING_FOR_ACCEPT'` so rallies cannot begin until the named opponent
        accepts on-ledger.

        Args:
            target_count: Positive number of ping-pong attempts to play.
            opponent: The `gcul.Account` invited to play as Player 2.

        Raises:
            Exception: If `target_count` is not positive or if `opponent` is the
                same account as the contract creator.
        """
        # `gculpy` raises `Exception` to abort execution and atomically revert
        # all state changes in the transaction.
        if target_count <= 0:
            raise Exception('Target count must be greater than zero.')
        if opponent == gcul.caller:
            raise Exception(
                'Opponent must be a different account from Player 1.'
            )

        self.player_one = gcul.caller
        self.player_two = opponent
        self.target_count = target_count
        self.current_count = 0
        self.phase = 'WAITING_FOR_ACCEPT'

    @gcul.readonly
    def _require_player(self) -> None:
        """Verifies that the immediate caller is one of the two players.

        A leading underscore makes this method private to the contract so it
        cannot be invoked directly by external transactions. Because public
        methods on GCUL are callable by any account with
        `ROLE_CONTRACT_PARTICIPANT`, contracts must check `gcul.caller`
        explicitly.

        Raises:
            Exception: If `gcul.caller` is neither `player_one` nor
                `player_two`.
        """
        if gcul.caller != self.player_one and gcul.caller != self.player_two:
            raise Exception(
                'Only the two registered players can interact with this game.'
            )

    def accept_game(self) -> None:
        """Records Player 2's acceptance and opens the game for Player 1's ping.

        Raises:
            Exception: If the caller is not one of the two players, if the game
                is no longer awaiting acceptance, or if the caller is not
                `player_two`.
        """
        self._require_player()
        if self.phase != 'WAITING_FOR_ACCEPT':
            raise Exception('Game has already been accepted.')
        if gcul.caller != self.player_two:
            raise Exception('Only Player 2 (the opponent) can accept the game.')

        self.phase = 'PLAYER_ONE_PING'

    def ping(self) -> None:
        """Records Player 1's ping turn and advances control to Player 2.

        Raises:
            Exception: If called by anyone other than `player_one`, before the
                opponent accepts, twice in a row, or after the game finishes.
        """
        self._require_player()
        if gcul.caller != self.player_one:
            raise Exception('Only Player 1 (the contract owner) can call ping.')
        if self.phase == 'WAITING_FOR_ACCEPT':
            raise Exception(
                'Opponent must accept the game before Player 1 can ping.'
            )
        if self.phase == 'FINISHED':
            raise Exception('Game has already finished.')
        if self.phase != 'PLAYER_ONE_PING':
            raise Exception(
                'Cannot ping twice in a row; waiting for Player 2 to pong.'
            )

        self.phase = 'PLAYER_TWO_PONG'

    def pong(self) -> None:
        """Records Player 2's pong, increments the count, and checks game end.

        Each valid `pong` completes one rally attempt and increments
        `self.current_count` by 1. Reaching `self.target_count` transitions the
        contract permanently to `'FINISHED'`.

        Raises:
            Exception: If called by anyone other than `player_two`, before the
                game is accepted, without a preceding `ping` (including two
                `pong` calls in a row), or after the game has finished.
        """
        self._require_player()
        if gcul.caller != self.player_two:
            raise Exception('Only Player 2 (the opponent) can call pong.')
        if self.phase == 'WAITING_FOR_ACCEPT':
            raise Exception('Opponent must accept the game before playing.')
        if self.phase == 'FINISHED':
            raise Exception('Game has already finished.')
        if self.phase != 'PLAYER_TWO_PONG':
            raise Exception(
                'Cannot pong out of turn; waiting for Player 1 to ping.'
            )

        self.current_count += 1
        if self.current_count >= self.target_count:
            self.phase = 'FINISHED'
        else:
            self.phase = 'PLAYER_ONE_PING'

    @gcul.readonly
    def get_phase(self) -> str:
        """Returns the current phase of the Ping Pong game.

        `@gcul.readonly` enforces at compile time and runtime that this method
        cannot mutate contract state or transfer funds.

        Returns:
            The active phase string stored on-ledger.
        """
        return self.phase

    @gcul.readonly
    def get_count(self) -> int:
        """Returns the number of completed ping-pong rallies so far.

        Returns:
            The current rally count stored in ledger world state.
        """
        return self.current_count

    @gcul.readonly
    def is_finished(self) -> bool:
        """Reports whether the game has reached its target rally count.

        Returns:
            `True` if `self.phase` is `'FINISHED'`, otherwise `False`.
        """
        return self.phase == 'FINISHED'
