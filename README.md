# Google Cloud Universal Ledger (GCUL) Samples

[Google Cloud Universal Ledger (GCUL)](https://docs.cloud.google.com/universal-ledger) provides a high-performance, secure, and fully managed ledger that acts as a single, immutable, and cryptographically verifiable source of truth for multi-party transaction workflows. This repository provides educational, non-production reference examples to demonstrate how developers can build and deploy applications on GCUL, showcasing key concepts like endpoint discovery, token management, and atomic Payment-vs-Payment (PVP) transfers.

The demonstration samples are organized into two main directories: the [rpc-client/](rpc-client) directory contains Python client scripts that interact with the GCUL gRPC API, while the [gculpy-contracts/](gculpy-contracts) directory contains programmable contracts written in Python using the `gculpy` framework.

To set up your local environment, run these commands to configure environment variables, authenticate with Google Cloud, and install dependencies:

```bash
cp .env.example .env
gcloud auth application-default login
make setup
```

`make setup` also compiles the GCUL protobuf stubs into `rpc-client/generated/` and installs them into `.venv` in editable mode (`pip install -e .`).

## RPC Client Samples (`rpc-client/`)

<!--
HTML because Markdown does not support merged cells.
-->
<table>
<thead>
<tr>
<th align="left">Sample File</th>
<th align="left">Sequence Diagram</th>
<th align="left">Description</th>
<th align="left">Run Command</th>
</tr>
</thead>
<tbody>

<tr>
<td><a href="rpc-client/01_list-endpoints.py">01_list-endpoints.py</a></td>
<td><a href="rpc-client/01_list-endpoints.svg">Sequence</a></td>
<td>Demonstrates how to discover and list active network endpoints for GCUL in a specific region.</td>
<td><code>.venv/bin/python rpc-client/01_list-endpoints.py</code></td>
</tr>

<tr>
<td><a href="rpc-client/02_fetch_transaction.py">02_fetch_transaction.py</a></td>
<td><a href="rpc-client/02_fetch_transaction.svg">Sequence</a></td>
<td>Demonstrates querying comprehensive transaction details (transaction certificate, status events, round certificate, Merkle proof) and follow-up endpoint/account metadata inspection (<code>GetEndpoint</code>, <code>QueryData</code>).</td>
<td><code>.venv/bin/python rpc-client/02_fetch_transaction.py &lt;transaction_digest_hex&gt;</code></td>
</tr>

<tr>
<td><a href="rpc-client/03_create_token_manager.py">03_create_token_manager.py</a></td>
<td><a href="rpc-client/03_create_token_manager.svg">Sequence</a></td>
<td>Demonstrates how a Currency Operator can create a new Token Manager on GCUL, using Cloud KMS to sign the transaction.</td>
<td><code>.venv/bin/python rpc-client/03_create_token_manager.py &lt;currency_operator_id&gt; &lt;kms_key_name&gt;</code></td>
</tr>

<tr>
<td><a href="rpc-client/04_pvp_transfer.py">04_pvp_transfer.py</a></td>
<td><a href="rpc-client/04_pvp_transfer.svg">Sequence</a></td>
<td>Demonstrates how to perform an atomic Payment-vs-Payment (PVP) transfer between two accounts using a chained transaction.</td>
<td><code>.venv/bin/python rpc-client/04_pvp_transfer.py &lt;account_a&gt; &lt;kms_key_a&gt; &lt;account_b&gt; &lt;kms_key_b&gt;</code></td>
</tr>

<tr>
<td><a href="rpc-client/05_coordinated_pvp_transfer.py">05_coordinated_pvp_transfer.py</a></td>
<td><a href="rpc-client/05_coordinated_pvp_transfer.svg">Sequence</a></td>
<td>Demonstrates an atomic PVP transfer between two accounts coordinated and submitted by a third-party account (the Coordinator).</td>
<td><code>.venv/bin/python rpc-client/05_coordinated_pvp_transfer.py &lt;account_a&gt; &lt;kms_key_a&gt; &lt;account_b&gt; &lt;kms_key_b&gt; &lt;coordinator_account&gt; &lt;coordinator_kms_key&gt;</code></td>
</tr>

<tr>
<td><a href="rpc-client/06_rotate_key.py">06_rotate_key.py</a></td>
<td><a href="rpc-client/06_rotate_key.svg">Sequence</a></td>
<td>Demonstrates how to rotate an account's primary signing public key on GCUL across any GCUL-supported Cloud KMS key types (such as EC P-256, ML-DSA-44, and ML-DSA-65) using the PRIMARY and ALTERNATE key slots, and verify the change on-ledger.</td>
<td><code>.venv/bin/python rpc-client/06_rotate_key.py &lt;user_account_id&gt; &lt;current_kms_key_name&gt; &lt;new_kms_key_name&gt;</code></td>
</tr>

<tr>
<td><a href="rpc-client/07_middleware.py">07_middleware.py</a></td>
<td><a href="rpc-client/07_middleware.svg">Sequence</a></td>
<td>Demonstrates a reference API Gateway exposing GCUL capabilities via a local REST API.</td>
<td>See the notes below</td>
</tr>

<tr>
<td colspan="4">

**Running the middleware sample**

<a href="rpc-client/07_middleware.py">`07_middleware.py`</a> is a reference FastAPI integration layer showing how a bank back-office bridges internal HTTP/REST systems to GCUL without requiring downstream services to manage protobufs or cryptographic keys directly. It teaches how to centralize Cloud KMS signing, sequence-number resolution, gRPC submission, and consensus finality polling behind standard endpoints for key export, account lifecycle, balance queries, and transfers.

Start the local server with the `--account-id` and `--kms-key` that will sign outgoing requests:

```bash
.venv/bin/python rpc-client/07_middleware.py \
  --account-id 1:TKN:EUR:00z74HpCV8BUwrZMEMXygvWhejsJQhxAkbLg1aGvPJMc0 \
  --kms-key projects/my-gcp-project/locations/de/keyRings/my-keyring/cryptoKeys/my-key/cryptoKeyVersions/1
```

Once running, open **[http://127.0.0.1:8888/docs](http://127.0.0.1:8888/docs)** (or pass `--port` to change the port) to test the endpoints in Swagger UI.

</td>
</tr>

</tbody>
</table>

## Programmable Contracts (`gculpy-contracts/`)

| Sample File | Description |
| :--- | :--- |
| [01_counter.py](gculpy-contracts/01_counter.py) | A simple programmable contract implementing a counter on the ledger. |
| [02_ping_pong.py](gculpy-contracts/02_ping_pong.py) | Demonstrates a two-player Ping Pong programmable contract enforcing opponent acceptance, participant authorization, strict turn order, and rally completion on the ledger. |

---

Eligibility for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security) is determined by the [Google Open Source Software Vulnerability Reward Program Rules](https://bughunters.google.com/about/rules/open-source/google-open-source-software-vulnerability-reward-program-rules).

---

> **DISCLAIMER: THIS IS EXAMPLE CODE**
> This repository and its contents are licensed under the [Apache 2.0 License](LICENSE) and provided strictly for educational and demonstration purposes. It is not intended for use in production environments. The code is provided "as-is" without any warranty or support commitments.
