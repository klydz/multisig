<p align="center">
  <a href="https://multisig.zip/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://multisig.zip/assets/images/logo-dark.png">
      <img src="https://multisig.zip/assets/images/logo.png" alt="multisig" width="320">
    </picture>
  </a>
</p>

# multisig

Offline multisig escrow for Bitcoin, EVM Safe accounts, and Monero.

`multisig` builds and verifies funding targets, settlement plans, PSBTs, Safe
calldata, Monero settlement plans, and approval tokens without connecting to a
node, RPC endpoint, or wallet. It never accepts private keys, private view keys,
wallet files, seed phrases, or multisig secret shares.

**Distribution:** `multisig`  
**Python import:** `multisig_escrow`  
**Documentation:** https://multisig.zip/  
**Version:** 0.1.3

## Install

```bash
pip install multisig
pip install "multisig[bitcoin]"
pip install "multisig[evm]"
pip install "multisig[monero]"
```

Python 3.11 or newer. The core package has no runtime dependencies. Chain
support is optional and imported lazily.

## Supported coins and chains

Only these coins and chains are supported for now.

**Bitcoin:** BTC on P2WSH sortedmulti with an optional CSV refund. The descriptor helpers also support P2SH P2WSH for lower level integrations.

**EVM:** ETH and allowlisted ERC20 on supported EVM chains with Safe v1.3.0 or v1.4.1. The token address must be present in `EvmChain.token_allowlist`.

**Monero:** XMR with experimental CLSAG 2 of 3 and optional pre signed `unlock_time` refund.

Additional coins and chains will be added in future releases.

## Role policy

Normal release and refund proposals require the configured quorum. An arbiter approval is accepted only after a dispute is opened.

## Quick start

The example assumes your application has already built `terms`, funding
evidence, and settlement parameters.

```python
from multisig_escrow import BitcoinEscrow, MemoryStore

store = MemoryStore()
escrow = BitcoinEscrow.create(terms, store=store)
target = escrow.funding_target()
escrow.fund(evidence, context)
proposal = escrow.propose_release(signer_id, params)
escrow.approve(signed_psbt)
settlement = escrow.finalize()
```

EVM flows use `EvmEscrow` with `SafeFundingEvidence`, `EvmReleaseParams`, or
`EvmRefundParams`. Monero flows use `MoneroEscrow` from
`multisig_escrow.monero` with `MoneroFundingEvidence`, `MoneroReleaseParams`, or
`MoneroRefundParams`. All three facades share the same FSM, optimistic store
contract, approval token rules, and broadcast and confirmation checks.

For Monero, funding requires a `MoneroFundingVerifier`, finalization requires a
`MoneroSettlementVerifier`, and CLSAG verification uses a pinned external
Monero Oxide verifier. Missing verifiers fail closed.

## Safe reload

A record has a `terms_hash` consistency value, not an authenticated trust
anchor. Keep the trusted hash outside the mutable store and verify it on every
load:

```python
from multisig_escrow import BitcoinEscrow

trusted_terms_hash = load_trusted_hash_from_signed_manifest(escrow_id)
escrow = BitcoinEscrow.load(
    escrow_id,
    store=store,
    clock=clock,
    trusted_terms_hash=trusted_terms_hash,
)
```

The same pattern applies to `EvmEscrow` and `MoneroEscrow`. Loading without a
trusted anchor is possible for migration and testing, but is unsafe for
production operation.

## Operator checklist

Every item is mandatory before funding.

**Terms anchor:** Persist the trusted terms hash or signed terms manifest outside the store.

**Device display:** Verify the destination, amount, fee, network, asset, change, and operation on the signing device.

**Payout check:** Confirm the payout destination through an independent channel.

**Confirmation policy:** Record a chain specific confirmation depth and freshness window.

**Concurrency:** Use one writer per escrow, or a per escrow lock or retry loop.

**Monero verifiers:** Pin the funding verifier and settlement verifier, and pin the Monero Oxide binary by hash.

**R24 acceptance:** Record explicit acceptance of R24 before using Monero.

**Stop rule:** Stop if any item cannot be checked.

## Contributions

Contributions are very much appreciated. If you find an issue, a vulnerability, or a bug, whether you used AI or not, please report it and submit a fix if you can. This project is maintained by one developer.

For security reports, read [SECURITY.md](SECURITY.md) before opening a public issue.

## Security status

**R24 remains Critical.** Monero CLSAG, RingCT, multisig, parser behavior,
wallet interoperability, and the native verifier boundary remain high risk.
Monero is experimental and must remain testnet and value capped. Use Monero
with real funds only after completing the operator checklist and explicitly
accepting R24.

Read [SECURITY.md](SECURITY.md) before deploying.

## License

MIT. See [LICENSE](LICENSE).
