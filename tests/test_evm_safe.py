from __future__ import annotations

import pytest

from multisig_escrow.core import MAX_UINT256, ValidationError
from multisig_escrow.evm import (
    EvmAddress,
    EvmChain,
    SafeAccount,
    SafeTx,
    SafeVersion,
)

SAFE = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
TO = EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359")
OWNERS = (
    EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"),
    EvmAddress.parse("0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"),
    EvmAddress.parse("0x52908400098527886E0F7030069857D2E4169EE7"),
)


def safe(version: SafeVersion = SafeVersion.V1_4_1) -> SafeAccount:
    return SafeAccount(SAFE, 1, OWNERS, 2, version)


def test_safe_versions() -> None:
    assert SafeVersion.V1_3_0.value == "1.3.0"
    assert SafeVersion.V1_4_1.value == "1.4.1"
    for version in (SafeVersion.V1_3_0, SafeVersion.V1_4_1):
        item = safe(version)
        assert item.version is version
        assert item.validate() is None


def test_safe_account_surface() -> None:
    item = safe()
    assert item.address == SAFE
    assert item.chain_id == 1
    assert item.owners == OWNERS
    assert item.threshold == 2
    assert item.deployment is None
    data = item.to_canonical()
    assert data["address"] == SAFE.value
    assert data["chain_id"] == 1
    assert data["owners"] == [owner.value for owner in OWNERS]
    assert data["threshold"] == 2
    assert data["version"] == "1.4.1"
    assert data["deployment"] is None
    listed = SafeAccount(SAFE, 1, list(OWNERS), 2, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    assert listed.owners == OWNERS


def test_safe_account_rejects_bad_addresses() -> None:
    with pytest.raises(ValidationError):
        SafeAccount(EvmAddress.zero(), 1, OWNERS, 2, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", 1, OWNERS, 2, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for chain_id in (0, -1, True, "1"):
        with pytest.raises(ValidationError):
            SafeAccount(SAFE, chain_id, OWNERS, 2, SafeVersion.V1_4_1)  # type: ignore[arg-type]


def test_safe_account_rejects_bad_owners() -> None:
    with pytest.raises(ValidationError):
        SafeAccount(SAFE, 1, (OWNERS[0],), 2, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount(SAFE, 1, (OWNERS[0], OWNERS[0]), 2, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount(SAFE, 1, (OWNERS[0], EvmAddress.zero()), 2, SafeVersion.V1_4_1)
    with pytest.raises(ValidationError):
        SafeAccount(SAFE, 1, (OWNERS[0], "owner"), 2, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SafeAccount(SAFE, 1, "owners", 2, SafeVersion.V1_4_1)  # type: ignore[arg-type]


def test_safe_account_rejects_bad_threshold() -> None:
    for threshold in (1, 0, -1, 4, True, "2"):
        with pytest.raises(ValidationError):
            SafeAccount(SAFE, 1, OWNERS, threshold, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    assert SafeAccount(SAFE, 1, OWNERS[:2], 2, SafeVersion.V1_4_1).threshold == 2


def test_safe_account_rejects_bad_version() -> None:
    for version in ("1.4.1", 1, object()):
        with pytest.raises(ValidationError):
            SafeAccount(SAFE, 1, OWNERS, 2, version)  # type: ignore[arg-type]


def test_evm_chain() -> None:
    item = safe()
    chain = EvmChain(1, "ethereum", item)
    assert chain.kind == "evm"
    assert chain.chain_id == 1
    assert chain.name == "ethereum"
    assert chain.safe is item
    assert chain.to_canonical() == {
        "kind": "evm",
        "chain_id": 1,
        "name": "ethereum",
        "safe": item.to_canonical(),
        "token_allowlist": None,
    }


def test_evm_chain_rejects_bad_fields() -> None:
    item = safe()
    with pytest.raises(ValidationError):
        EvmChain(2, "ethereum", item)
    with pytest.raises(ValidationError):
        EvmChain(0, "ethereum", item)
    with pytest.raises(ValidationError):
        EvmChain(1, "", item)
    with pytest.raises(ValidationError):
        EvmChain(1, "X" * 65, item)
    with pytest.raises(ValidationError):
        EvmChain(1, "ethereum", object())  # type: ignore[arg-type]


def test_safe_tx_native() -> None:
    tx = SafeTx(TO, 10**18, b"", nonce=7)
    assert tx.to == TO
    assert tx.value == 10**18
    assert tx.data == b""
    assert tx.operation == 0
    assert tx.safe_tx_gas == 0
    assert tx.base_gas == 0
    assert tx.gas_price == 0
    assert tx.gas_token == EvmAddress.zero()
    assert tx.refund_receiver == EvmAddress.zero()
    assert tx.nonce == 7
    assert tx.to_canonical() == {
        "to": TO.value,
        "value": 10**18,
        "data": "",
        "operation": 0,
        "safe_tx_gas": 0,
        "base_gas": 0,
        "gas_price": 0,
        "gas_token": EvmAddress.zero().value,
        "refund_receiver": EvmAddress.zero().value,
        "nonce": 7,
    }
    assert SafeTx(TO, 0, b"\x01\x02", nonce=MAX_UINT256).data == b"\x01\x02"


def test_safe_tx_rejects_bad_fields() -> None:
    with pytest.raises(ValidationError):
        SafeTx(EvmAddress.zero(), 0, b"", nonce=0)
    with pytest.raises(ValidationError):
        SafeTx("to", 0, b"", nonce=0)  # type: ignore[arg-type]
    for value in (-1, True, "1", MAX_UINT256 + 1):
        with pytest.raises(ValidationError):
            SafeTx(TO, value, b"", nonce=0)  # type: ignore[arg-type]
    for data in ("", bytearray(b""), None):
        with pytest.raises(ValidationError):
            SafeTx(TO, 0, data, nonce=0)  # type: ignore[arg-type]
    for operation in (1, -1, True):
        with pytest.raises(ValidationError):
            SafeTx(TO, 0, b"", operation=operation, nonce=0)  # type: ignore[arg-type]
    for field in ("safe_tx_gas", "base_gas", "gas_price"):
        with pytest.raises(ValidationError):
            SafeTx(TO, 0, b"", nonce=0, **{field: 1})
    with pytest.raises(ValidationError):
        SafeTx(TO, 0, b"", nonce=0, gas_token=SAFE)
    with pytest.raises(ValidationError):
        SafeTx(TO, 0, b"", nonce=0, refund_receiver=SAFE)
    for nonce in (-1, True, "1", MAX_UINT256 + 1):
        with pytest.raises(ValidationError):
            SafeTx(TO, 0, b"", nonce=nonce)  # type: ignore[arg-type]


def test_safe_account_builders_are_explicit() -> None:
    from multisig_escrow.evm import safe as safe_module

    assert hasattr(SafeAccount, "build_native_transfer")
    assert hasattr(SafeAccount, "build_erc20_transfer")
    for name in ("execution_calldata", "exec_transaction", "sign_digest"):
        assert not hasattr(SafeAccount, name)
        assert not hasattr(safe_module, name)


def test_safe_deployment_canonical() -> None:
    class Deployment:
        def to_canonical(self):
            return {"kind": "fake"}

    class Plain:
        pass

    with_deployment = SafeAccount(
        SAFE,
        1,
        OWNERS,
        2,
        SafeVersion.V1_4_1,
        Deployment(),
    )
    assert with_deployment.to_canonical()["deployment"] == {"kind": "fake"}
    with pytest.raises(ValidationError):
        SafeAccount(
            SAFE,
            1,
            OWNERS,
            2,
            SafeVersion.V1_4_1,
            Plain(),
        )
