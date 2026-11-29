# Security

## Status

**Version:** 0.1.2  
**R24:** Critical  

**R24 remains Critical.** Monero CLSAG, RingCT, multisig, parser behavior,
wallet interoperability, and the native verifier boundary remain high risk.
Monero is experimental and must remain testnet and value capped.

## Scope

Only these coins and chains are supported for now.

**Bitcoin:** BTC with P2WSH, descriptors, and PSBT.

**EVM:** ETH and allowlisted ERC20 on supported EVM chains with Safe v1.3.0 or v1.4.1.

**Monero:** XMR with experimental CLSAG 2 of 3.

Additional coins and chains will be added in future releases. Other chains are out of scope.

## Operator checklist

Every item is mandatory. If any item cannot be checked and recorded, do not
create, fund, approve, or broadcast an escrow.

**Terms anchor:** Persist a trusted terms hash or signed terms manifest outside the mutable store and verify it on every load.

**Device display:** The signer reads destination, amount, fee, network, asset, change, and operation on the signing device.

**Payout check:** Compare the payout destination against an independent channel, not chat, email, a screenshot, or coordinator UI.

**Confirmation policy:** Record a chain specific depth and freshness window appropriate to the value at risk and reject stale or future tips.

**Concurrency:** Use one writer per escrow, a per escrow lock or queue, or a retry loop after reload.

**Monero verifiers:** Pin the funding verifier and settlement verifier, build the Monero Oxide 0.1.0 binary from pinned source, pin it by hash, and verify its digest on every deployment.

**R24 acceptance:** For Monero, record explicit signed acceptance of R24, the value cap, and the testnet or stagenet rollout.

**Store integrity:** Do not treat `MemoryStore` as tamper evident. Use an authenticated store or append only audit log.

## Terms authenticity

A record has a `terms_hash` consistency value, not an authenticated trust
anchor. The store is not trusted to define the terms.

Persist the expected terms hash, or a signed terms manifest, outside the mutable
store and verify it on every load with the facade parameter or
`multisig_escrow.require_trusted_terms`.

```python
escrow = BitcoinEscrow.load(
    escrow_id,
    store=store,
    clock=clock,
    trusted_terms_hash=trusted_terms_hash,
)
```

The same pattern applies to `EvmEscrow` and `MoneroEscrow`. Loading without an
anchor is possible for migration and testing, but is unsafe for production.

## Concurrency

The store uses optimistic revision checks. Concurrent writers can receive
`StoreConflictError` and the library fails closed rather than merging state.

Use one writer per escrow, wrap each escrow in a per escrow lock or queue, or
retry the losing operation after reloading the latest record. Do not share
mutable facade instances across threads without external serialization.

## Monero verifiers and native binary

Monero requires trusted external components.

**Funding verifier:** `MoneroFundingVerifier` verifies funding evidence.

**Settlement verifier:** `MoneroSettlementVerifier` attests the payout address and amount.

**Native verifier:** The Monero Oxide 0.1.0 verifier is external and is not bundled in the wheel.

Build the native verifier from pinned source, verify its hash, ship it through
a signed release channel, and select it with `MONERO_OXIDE_VERIFY_BIN`,
`MONERO_OXIDE_VERIFY_SHA256`, or `MoneroOxideVerifier(path, expected_sha256)`.
Missing, failing, or malformed verifier output fails closed.

The native verifier binds raw output keys and commitments, but RingCT hides
address and amount. That disclosure remains the responsibility of the pinned
`MoneroSettlementVerifier`. No private view key is accepted by the library.

## Evidence

All chain evidence is caller supplied. The library verifies structure,
signatures, payload binding, and declared freshness, but it cannot query a chain
or prove inclusion. Use a trusted node, independent verifier, or chain proof for
funding, maturity, broadcast, and confirmation evidence.

## Known limitations

* A quorum of signers can collude and spend the escrow outside the library. The library coordinates honest signers. It does not replace the on chain multisig.
* Funding, confirmation, and broadcast evidence is supplied by the caller. The library cannot query a chain or prove inclusion.
* The library does not enforce an ERC20 allowlist. The application must choose and verify tokens.
* Approval tokens are in process capability objects. They are not portable signatures and do not survive a restart or cross process use.
* Bitcoin settlement supports one funding UTXO and a strict PSBT format. Test each signing device before production use.
* A CSV refund signer can spend the escrow to any address after the delay. The script cannot restrict the destination.
* Terminal states do not handle chain reorganizations. Verify finality with a trusted source.
* Monero funding and settlement verifiers are not shipped by this package. Integrators must provide them and independently verify the native binary.
* Any signer can use an arbiter address in an ordinary quorum. The dispute policy only adds an arbiter requirement when a dispute is opened.
* Abandoning a proposal does not revoke a signature that was already handed to a counterparty. Only spending the UTXO invalidates a Bitcoin signature.

## Contributions

Contributions are very much appreciated. If you find an issue, a vulnerability, or a bug, whether you used AI or not, please report it and submit a fix if you can. This project is maintained by one developer.

## Reporting

Report suspected vulnerabilities privately to the maintainers. Do not open a
public issue for a report that may affect funds.

Use GitHub private vulnerability reporting:

https://github.com/klydz/multisig/security/advisories/new

Include the affected version, chain, reproduction steps or vector, impact, and
any proposed mitigation. This project is maintained by one developer. Reports
are handled on a best effort basis, typically within 7 days.
