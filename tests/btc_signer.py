from __future__ import annotations

from dataclasses import dataclass

from embit import bip32
from embit.psbt import PSBT

from multisig_escrow.bitcoin import BitcoinNetwork, BitcoinPolicy, BtcSigner
from multisig_escrow.core import SignerId


@dataclass(frozen=True)
class TestWallet:
    policy: BitcoinPolicy
    roots: tuple[bip32.HDKey, ...]


def _wallet(seed_byte: int, signer_id: str) -> tuple[BtcSigner, bip32.HDKey]:
    root = bip32.HDKey.from_seed(bytes([seed_byte]) * 32)
    public = root.to_public()
    signer = BtcSigner(
        public.to_base58(),
        root.my_fingerprint,
        "",
        "0/0",
        BitcoinNetwork.MAINNET,
        SignerId(signer_id),
    )
    return signer, root


def make_wallet(wrapped: bool = False) -> TestWallet:
    signers = []
    roots = []
    for seed, signer_id in zip((1, 2, 3), ("buyer", "seller", "arbiter"), strict=True):
        signer, root = _wallet(seed, signer_id)
        signers.append(signer)
        roots.append(root)
    return TestWallet(
        policy=BitcoinPolicy(2, tuple(signers), BitcoinNetwork.MAINNET, wrapped),
        roots=tuple(roots),
    )


def sign(psbt_base64: str, root: bip32.HDKey) -> str:
    psbt = PSBT.from_base64(psbt_base64)
    psbt.sign_with(root)
    if not any(inp.partial_sigs for inp in psbt.inputs):
        raise AssertionError("signer produced no signature")
    return psbt.to_base64()
