# Monero Oxide Verifier

External native verifier for Monero cryptographic evidence. It is built from the
pinned Rust source in this directory and is **not bundled** in the Python wheel.

- Backend: `monero-oxide 0.1.0`
- Curve backend: `curve25519-dalek 4.1.3`
- Status: **unaudited**
- Residual risk: **R24 remains Critical**

## Build

```bash
cargo build --release --manifest-path tools/monero_oxide_verify/Cargo.toml
```

## Pin and select

Production deployments must:

1. Build from a pinned source revision and a reviewed `Cargo.lock`.
2. Verify dependency hashes and the resulting binary digest.
3. Ship the binary through the same signed release channel as the Python wheel.
4. Select it explicitly:

```bash
export MONERO_OXIDE_VERIFY_BIN=/absolute/path/to/monero_oxide_verify
```

Do not download a prebuilt verifier at runtime. Do not accept a caller-supplied
binary as trusted without independent integrity verification.

If the binary is absent, not executable, times out, or returns malformed output,
the adapter fails closed with `DependencyError` or `VerificationError`.

## Runtime contract

The verifier reads a JSON envelope on stdin and returns structured evidence. It
checks:

- transaction parsing
- CLSAG signatures with caller-supplied ring members
- Bulletproof or Bulletproof+ range proof
- commitment balance
- fee and unlock-time extraction
- exact output public keys and output commitments, in transaction order

It does not scan wallets, build transactions, handle private keys, derive keys,
or call a network. It is a cryptographic verifier, not a wallet or node. It
cannot prove the payout address/amount from RingCT outputs; that requires the
separate required settlement verifier.

## Integration boundary

Python constructs `MoneroSettlementPlan` metadata and passes raw signed
transaction bytes plus ring context to the verifier. Raw Monero consensus
serialization, wallet signing, multisig key exchange, key-share generation,
wallet scanning, and broadcast remain external.

## Audit requirement

R24 remains Critical until an independent audit covers:

- the Python adapter and key-image binding,
- this pinned native verifier and its dependency graph,
- CLSAG, RingCT, and Bulletproof handling,
- the 2-of-3 multisig workflow and wallet interoperability matrix.

No production mainnet funds should rely on this verifier before that audit.
