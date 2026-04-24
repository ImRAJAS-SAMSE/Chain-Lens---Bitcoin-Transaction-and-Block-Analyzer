# Chain Lens: Advanced Bitcoin Transaction Intelligence Platform

Chain Lens is an advanced Bitcoin analysis platform I designed and built independently from the ground up.

The core idea was to combine protocol-accurate transaction and block parsing with a human-first visualization layer, so the same engine can serve both machine validation and non-technical explanation.

This project focuses deeply on Bitcoin transaction serialization, script classification, fee accounting, SegWit mechanics, timelocks, and block/undo parsing at Core data-file level.

---

## Project scope

- Signature validation and script execution are intentionally out of scope. The focus is parsing, accounting, and classification.
- In fixture mode, all required prevouts are provided directly, so no node/API fetch is required.
- The current implementation target is Bitcoin mainnet.

## Delivered components

This project includes both:

1. **CLI analyzer** (machine-checkable correctness).
2. **Web transaction visualizer** (human-friendly explanation + graphics).

---

## Repository interface

The repository exposes these scripts:

### 1) `cli.sh`

- Reads the fixture file.
- Runs your CLI analyzer.
- If the mode specified is `--block`, runs in block parsing mode; otherwise, runs in single-transaction mode.
- Writes the JSON report to a file named `out/<txid>.json` (where `<txid>` is the computed transaction ID). The `out/` directory must be created if it does not exist.
- If the fixture is a **single-transaction** fixture (no `"mode"` field), also prints the JSON report to **stdout**.
- Exits:
  - `0` on success
  - `1` on error (invalid fixture, malformed tx, inconsistent prevouts, etc.)

### 2) `web.sh`

- Starts the web visualizer.
- Must print a single line containing the URL (e.g. `http://127.0.0.1:3000`) to stdout.
- Must keep running until terminated (CTRL+C / SIGTERM).
- Must honor `PORT` if set (default `3000`).

---

## Fixture input format (for `cli.sh`)

Fixture JSON schema (transaction mode):

```json
{
  "network": "mainnet",
  "raw_tx": "0200000001...",
  "prevouts": [
    {
      "txid": "11...aa",
      "vout": 0,
      "value_sats": 123456,
      "script_pubkey_hex": "0014..."
    }
  ]
}
```

Implementation notes:

- `raw_tx` is hex-encoded Bitcoin transaction bytes (no `0x` prefix).
- `prevouts` provides the **spent outputs** so you can compute fees.
- `prevouts` is not assumed to match transaction input order; matching is done by `(txid, vout)`.
- Missing, duplicated, or non-matching prevouts are treated as hard errors.

---

## Block parsing mode

Block-level analysis uses Bitcoin Core's raw data files directly instead of a fixture JSON.

### Block-mode CLI invocation

```bash
cli.sh --block <blk*.dat> <rev*.dat> <xor.dat>
```

- `<blk*.dat>`: path to a Bitcoin Core block data file (e.g. `blk00000.dat`). A single file may contain **multiple blocks** — your parser must parse and generate a report for every block in the file.
- `<rev*.dat>`: path to the corresponding undo data file (e.g. `rev00000.dat`). Contains the prevout information (value + scriptPubKey) for every input spent in the block, in the same format as Bitcoin Core's undo records. This mirrors how Bitcoin Core stores the data needed to reverse a block during a reorg.
- `<xor.dat>`: path to the XOR key file used by Bitcoin Core to obfuscate `blk*.dat` and `rev*.dat` files. Your parser must XOR-decode the block and undo data before parsing. If the XOR key is all zeros, no transformation is needed.

When the CLI receives `--block`, it runs in block mode. Otherwise, it runs in single-transaction mode by default.

### Block-mode output file

For each block in the file, the CLI must write a separate JSON report to a file named `out/<block_hash>.json` (where `<block_hash>` is the computed block hash in standard reversed-hex convention). The `out/` directory must be created if it does not exist. Block-mode output is **not** printed to stdout (only the files are written).

### Block-mode CLI behavior

In block mode, the CLI performs:

1. Parse the 80-byte block header.
2. Parse all transactions.
3. Parse the undo data to recover prevouts for all non-coinbase inputs.
4. Compute the merkle root from the parsed transactions.
5. **Verify** the computed merkle root matches the header's `merkle_root`. If mismatch, return a structured error.
6. Identify the coinbase transaction (first tx): it must have exactly one input with `txid = 0x00...00` and `vout = 0xFFFFFFFF`.
7. For the coinbase input, decode the BIP34 block height from the scriptSig.

### Block-mode output

```json
{
  "ok": true,
  "mode": "block",
  "block_header": {
    "version": 536870912,
    "prev_block_hash": "...",
    "merkle_root": "...",
    "merkle_root_valid": true,
    "timestamp": 1710000000,
    "bits": "...",
    "nonce": 12345,
    "block_hash": "..."
  },
  "tx_count": 150,
  "coinbase": {
    "bip34_height": 800000,
    "coinbase_script_hex": "...",
    "total_output_sats": 631250000
  },
  "transactions": [ "/* same format as single-tx analysis, one per tx */" ],
  "block_stats": {
    "total_fees_sats": 6250000,
    "total_weight": 3996000,
    "avg_fee_rate_sat_vb": 25.1,
    "script_type_summary": {
      "p2wpkh": 420,
      "p2tr": 180,
      "p2sh": 55,
      "p2pkh": 30,
      "p2wsh": 12,
      "op_return": 8,
      "unknown": 2
    }
  }
}
```

**Notes:**
- `total_fees_sats` is the sum of fees across all non-coinbase transactions.
- Prevout data for all non-coinbase inputs comes exclusively from the undo file (`rev*.dat`). There is no `prevouts` array in block mode.

---

## Transaction output format

```json
{
  "ok": true,
  "network": "mainnet",
  "segwit": true,
  "txid": "...",
  "wtxid": "...",
  "version": 2,
  "locktime": 800000,
  "size_bytes": 222,
  "weight": 561,
  "vbytes": 141,
  "total_input_sats": 123456,
  "total_output_sats": 120000,
  "fee_sats": 3456,
  "fee_rate_sat_vb": 24.51,
  "rbf_signaling": true,
  "locktime_type": "block_height",
  "locktime_value": 800000,
  "segwit_savings": {
    "witness_bytes": 107,
    "non_witness_bytes": 115,
    "total_bytes": 222,
    "weight_actual": 561,
    "weight_if_legacy": 888,
    "savings_pct": 36.82
  },
  "vin": [
    {
      "txid": "...",
      "vout": 0,
      "sequence": 4194311,
      "script_sig_hex": "...",
      "script_asm": "...",
      "witness": ["..."],
      "script_type": "p2wpkh",
      "address": "bc1...",
      "prevout": {
        "value_sats": 123456,
        "script_pubkey_hex": "..."
      },
      "relative_timelock": {
        "enabled": true,
        "type": "blocks",
        "value": 7
      }
    }
  ],
  "vout": [
    {
      "n": 0,
      "value_sats": 120000,
      "script_pubkey_hex": "...",
      "script_asm": "OP_0 OP_PUSHBYTES_20 89abcdef0123456789abcdef0123456789abcdef",
      "script_type": "p2wpkh",
      "address": "bc1..."
    },
    {
      "n": 1,
      "value_sats": 0,
      "script_pubkey_hex": "6a08736f622d32303236",
      "script_asm": "OP_RETURN OP_PUSHBYTES_8 736f622d32303236",
      "script_type": "op_return",
      "address": null,
      "op_return_data_hex": "736f622d32303236",
      "op_return_data_utf8": "sob-2026",
      "op_return_protocol": "unknown"
    }
  ],
  "warnings": [
    { "code": "RBF_SIGNALING" }
  ]
}
```

Field rules:

- `txid`: hex string (64 chars), standard display convention.
- `wtxid`: must be `null` for non-SegWit transactions.
- `fee_rate_sat_vb`: JSON number with small rounding tolerance (+/-0.01).
- `address`: required for recognized types (on both inputs and outputs), else `null`.
- `vout[n].n`: must equal the output index `n` (0-based).
- `witness`: for legacy txs, return `[]` for each input. For SegWit, return the **exact** witness stack items in order (hex strings, including empty items as `""`).
- `warnings`: order does not matter.
- `segwit_savings`: must be `null` for non-SegWit transactions.

On error:

- `error.code` and `error.message` must be present and non-empty strings.

Failure output format:

```json
{ "ok": false, "error": { "code": "INVALID_TX", "message": "..." } }
```

---

## Script classification (outputs)

Classify each output `script_pubkey_hex` into one of these `script_type` values:

- `p2pkh`
- `p2sh`
- `p2wpkh`
- `p2wsh`
- `p2tr`
- `op_return`
- `unknown`

For recognized types (`p2pkh`, `p2sh`, `p2wpkh`, `p2wsh`, `p2tr`), `address` must be the corresponding mainnet address string. For anything else, `address` must be `null`.

### OP_RETURN payload decoding

For outputs classified as `op_return`, add three additional fields:

- `op_return_data_hex`: concatenation of all data pushes after `OP_RETURN`, in order. If there are no data pushes (bare `OP_RETURN`), return `""`.
- `op_return_data_utf8`: UTF-8 decode of the raw bytes. If the bytes are not valid UTF-8, return `null`.
- `op_return_protocol`: detect known protocols by prefix:
  - `"omni"` — data starts with `6f6d6e69` (ASCII "omni")
  - `"opentimestamps"` — data starts with `0109f91102`
  - `"unknown"` — anything else (including empty)

**Parsing requirement:** OP_RETURN payloads may use any valid push opcode (direct push `0x01`-`0x4b`, `OP_PUSHDATA1`, `OP_PUSHDATA2`, `OP_PUSHDATA4`). Your parser must handle all of these, not just assume a single direct push. Multiple push operations after `OP_RETURN` are concatenated.

---

## Script classification (inputs)

Classify each input's spend type into a `script_type` field on every `vin[]` entry:

- `p2pkh`
- `p2sh-p2wpkh`
- `p2sh-p2wsh`
- `p2wpkh`
- `p2wsh`
- `p2tr_keypath`
- `p2tr_scriptpath`
- `unknown`

Also add `address` to each `vin[]` entry, derived from the prevout scriptPubKey using the same rules as output addresses.

---

## Script disassembly

Add a `script_asm` field to:
- Each `vout[]` (disassembly of `script_pubkey_hex`)
- Each `vin[]` (disassembly of `script_sig_hex`)

**Format:** space-separated tokens. Opcodes use their standard names (`OP_DUP`, `OP_HASH160`, `OP_CHECKSIG`, etc.). Data pushes are rendered as `OP_PUSHBYTES_<n> <hex>` for direct pushes (`0x01`-`0x4b`), `OP_PUSHDATA1 <hex>` / `OP_PUSHDATA2 <hex>` / `OP_PUSHDATA4 <hex>` for extended pushes. `OP_0` is rendered as `OP_0`. `OP_1` through `OP_16` are rendered as `OP_1`..`OP_16`. Empty scripts produce `""`.

**Example:**
```
"script_asm": "OP_DUP OP_HASH160 OP_PUSHBYTES_20 89abcdef0123456789abcdef0123456789abcdef OP_EQUALVERIFY OP_CHECKSIG"
```

**Opcode table:** implementation supports all opcodes defined in Bitcoin Core. Unknown/undefined opcodes render as `OP_UNKNOWN_<0xNN>`.

Witness items are **not** disassembled (they are raw data stack items, not scripts) — with one exception: for `p2wsh` and `p2sh-p2wsh` inputs, add a `witness_script_asm` field containing the disassembly of the last witness item (the witnessScript).

---

## Timelock & RBF detection

Add the following top-level fields to the CLI output:

- `rbf_signaling`: `boolean` — whether the transaction signals BIP125 replaceability.
- `locktime_type`: one of `"none"`, `"block_height"`, or `"unix_timestamp"`.
- `locktime_value`: the raw locktime integer.

### Per-input relative timelock (BIP68)

Add a `relative_timelock` object to each `vin[]` entry with the following shape:

- `{ "enabled": false }` — when relative timelock is disabled. Omit `type` and `value`.
- `{ "enabled": true, "type": "blocks", "value": <blocks> }` — block-based relative lock.
- `{ "enabled": true, "type": "time", "value": <seconds> }` — time-based relative lock.

---

## Weight / vbytes rules

Compute `size_bytes`, `weight`, and `vbytes` according to BIP141.

---

## Witness discount analysis

For SegWit transactions, add a `segwit_savings` object to the top-level output with the following fields:

- `witness_bytes`
- `non_witness_bytes`
- `total_bytes`
- `weight_actual`
- `weight_if_legacy`
- `savings_pct` (rounded to 2 decimal places)

For non-SegWit transactions, `segwit_savings` must be `null`.

Refer to BIP141 for how witness and non-witness bytes are defined and weighted.

---

## Warnings (required codes)

Emit warning codes when:

- `HIGH_FEE`: if `fee_sats > 1_000_000` OR `fee_rate_sat_vb > 200`
- `DUST_OUTPUT`: any non-`op_return` output has `value_sats < 546`
- `UNKNOWN_OUTPUT_SCRIPT`: any output has `script_type == "unknown"`
- `RBF_SIGNALING`: if `rbf_signaling` is `true`

You may add more warnings, but these codes must be present when applicable.

---

## Web visualizer requirements

Your web app must:

- Provide a **single-page transaction visualizer** that can analyze a fixture transaction and explain it in plain English.
- Use visuals: diagrams, annotations, callouts, color-coding, etc.
- Make it understandable for non-technical users (avoid jargon or define it inline).

Recommended UX direction:

- A "story" view: **What happened?** -> **Who paid whom?** -> **What did it cost?** -> **Is anything risky?**
- A visual graph:
  - Inputs on the left, outputs on the right, arrows connecting the "value flow"
  - Highlight fee as a "missing slice" (inputs minus outputs)
- Tooltips for terms like "input", "output", "fee", "vbytes", "SegWit", "OP_RETURN"
- One-click "show technical details" section for hex/script fields
- Good defaults for non-technical users: hide raw hex until requested

Minimum functional scope:

1. A way to load a transaction fixture (paste the JSON fixture contents OR paste `raw_tx` hex and `prevouts`).
2. A way to upload block files (`blk*.dat`, `rev*.dat`, `xor.dat`) for block-mode analysis.
3. A rendered view that includes (visibly):
   - `txid`
   - fee and feerate
   - number of inputs and outputs
   - script type labels per output (e.g. "P2WPKH", "Taproot", "OP_RETURN")
4. For block mode: a block overview showing tx count, total fees, and a transaction list that can be expanded to see individual tx analysis.
5. Must not require external internet access to function once dependencies are installed.
6. Must expose a health endpoint: `GET /api/health` -> `200` with JSON `{ "ok": true }`.

---

## Sample test runs

Public fixtures will be provided in `fixtures/`.

Example:

```bash
cli.sh fixtures/transactions/tx_legacy_p2pkh.json
```

These fixtures are examples only. The analyzer is implemented to be resilient across a broad range of transaction and block patterns according to Bitcoin format rules and the contract above.

---

## Implemented acceptance targets

- `cli.sh` runs successfully on provided fixtures.
- CLI JSON output follows the required schema and protocol rules (txid/wtxid, vbytes/weight, fees, script typing, warnings, timelocks, script disassembly, segwit savings).
- Web app starts through `web.sh` and serves required endpoints (`/api/health`, `/api/analyze`).
- Error responses are structured JSON with non-empty `error.code` and `error.message`.
- A short walkthrough video link is included in `demo.md` at repository root.

---

## Extended validation categories

The analyzer is designed to handle a broad set of scenarios, including:

- Taproot keypath spend (1 witness item, 64 bytes)
- Taproot scriptpath spend (witness with script, control block starting with `0xc0`/`0xc1`)
- P2SH-P2WPKH input (nested SegWit)
- P2SH-P2WSH input (nested SegWit multisig)
- P2WSH input with complex witnessScript
- Transaction with RBF signaling (`sequence = 0xFFFFFFFD`)
- Transaction with relative timelock (BIP68 -- blocks-based)
- Transaction with relative timelock (BIP68 -- time-based)
- Transaction with absolute locktime (block height)
- Transaction with absolute locktime (unix timestamp)
- OP_RETURN with `OP_PUSHDATA1`
- OP_RETURN with multiple pushes
- OP_RETURN with Omni prefix
- OP_RETURN with non-UTF8 binary data
- A small raw block with undo file (e.g., a real mainnet block with 5-10 transactions)
- A block with invalid merkle root (should error)
- A block with truncated/malformed undo data (should error)
- A block with undo data containing compressed P2PK scripts (nSize 2/3 and 4/5)
- A block with undo data using special-type compression (nSize 0 = P2PKH, nSize 1 = P2SH)
- A block with undo data containing raw scripts (nSize >= 6)
- Transaction with all inputs having disabled relative timelocks (bit 31 set)
- Transaction mixing RBF-signaling and non-signaling inputs

---

## Validation approach

Validation combines:

- Automated CLI verification using fixture-based checks.
- Real block/undo parsing checks in block mode.
- API health validation through `GET /api/health`.
- Manual UX review for clarity, visualization quality, and explanatory flow.
- Code quality review for readability and structure.

---

## Development integrity

- This codebase is my own original implementation.
- AI assistants were used only as productivity tools while retaining full understanding and ownership of the logic.
- Open-source libraries and public Bitcoin documentation were used for research and protocol reference.

