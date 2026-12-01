# Monero Oxide Verifier

External native verifier for Monero cryptographic evidence. It is built from the
pinned Rust source in this directory and is not bundled in the Python wheel.

* Backend: `monero-oxide 0.1.0`
* Curve backend: `curve25519-dalek 4.1.3`
* Status: internal verifier
* R24: Critical

## Build

```bash
cargo build --release --manifest-path tools/monero_oxide_verify/Cargo.toml
```

## Pin and select

Production deployments:

1. Build from a pinned source revision and a reviewed `Cargo.lock`.
2. Verify dependency hashes and the resulting binary digest.
3. Ship the binary through the same signed release channel as the Python wheel.
4. Select it explicitly:

```bash
export MONERO_OXIDE_VERIFY_BIN=/absolute/path/to/monero_oxide_verify
```

Use a locally built or independently verified binary. The adapter fails closed
with `DependencyError` or `VerificationError` when the binary is absent, not
executable, times out, or returns malformed output.

## Runtime contract

The verifier reads a JSON envelope on stdin and returns structured evidence. It
checks:

* transaction parsing
* CLSAG signatures with caller supplied ring members
* Bulletproof or Bulletproof+ range proof
* commitment balance
* fee and unlock time extraction
* exact output public keys and output commitments, in transaction order

Payout address and amount are established by the separate required settlement
verifier.

## Integration boundary

Python constructs `MoneroSettlementPlan` metadata and passes raw signed
transaction bytes plus ring context to the verifier. External components handle
raw Monero consensus serialization, wallet signing, multisig key exchange, key
share generation, wallet scanning, and broadcast.
