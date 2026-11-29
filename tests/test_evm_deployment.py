from __future__ import annotations

import inspect

import pytest
from eth_abi.abi import decode
from eth_utils.crypto import keccak

from multisig_escrow.core import ValidationError
from multisig_escrow.evm import (
    EvmAddress,
    SafeDeployment,
    SafeSetupCall,
    SafeVersion,
    generate_salt_nonce,
)
from multisig_escrow.evm import deployment as deployment_module

FACTORY = EvmAddress.parse("0x1111111111111111111111111111111111111111")
SINGLETON = EvmAddress.parse("0x2222222222222222222222222222222222222222")
FALLBACK = EvmAddress.parse("0x3333333333333333333333333333333333333333")
OWNERS = (
    EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
    EvmAddress.parse("0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"),
    EvmAddress.parse("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"),
)
CODE = bytes.fromhex("6001600252600360045260056000f3")
SALT = b"\x11" * 32
PREDICTED = "0x1cE407172bB8C05A39D7286C60C8a96e423ede18"
SETUP_SELECTOR = bytes.fromhex("b63e800d")
CREATE_PROXY_SELECTOR = bytes.fromhex("1688f0b9")
CALL_DATA_HASH = "c4d32ae5916d682a1ce051e4747bcbde0377a81f8d7e883139e991fed7809064"
INITIALIZER_HASH = "a0d55517cfe7f3f29224d07c4eeffa72cc43e74c0f448a5f883b4f23788dec9b"


def deployment(version: SafeVersion = SafeVersion.V1_4_1) -> SafeDeployment:
    return SafeDeployment(1, FACTORY, SINGLETON, CODE, FALLBACK, version)


def test_known_create2_vector() -> None:
    item = deployment()
    assert item.predict_address(OWNERS, 2, SALT).value == PREDICTED
    call = item.build_setup_call(OWNERS, 2, SALT)
    assert call.to == FACTORY
    assert call.value == 0
    assert call.predicted_address.value == PREDICTED
    assert call.data[:4] == CREATE_PROXY_SELECTOR
    assert keccak(call.data).hex() == CALL_DATA_HASH


def test_setup_call_fields() -> None:
    item = deployment()
    call = item.build_setup_call(OWNERS, 2, SALT)
    singleton, initializer, salt = decode(
        ("address", "bytes", "uint256"),
        call.data[4:],
    )
    assert EvmAddress.parse(singleton) == SINGLETON
    assert salt == int.from_bytes(SALT, "big")
    assert initializer[:4] == SETUP_SELECTOR
    assert keccak(initializer).hex() == INITIALIZER_HASH
    owners, threshold, to, data, fallback, token, payment, receiver = decode(
        (
            "address[]",
            "uint256",
            "address",
            "bytes",
            "address",
            "address",
            "uint256",
            "address",
        ),
        initializer[4:],
    )
    assert tuple(EvmAddress.parse(owner) for owner in owners) == tuple(
        sorted(OWNERS, key=lambda owner: owner.to_bytes())
    )
    assert threshold == 2
    assert EvmAddress.parse(to).is_zero()
    assert data == b""
    assert EvmAddress.parse(fallback) == FALLBACK
    assert EvmAddress.parse(token).is_zero()
    assert payment == 0
    assert EvmAddress.parse(receiver).is_zero()
    assert call.to_canonical()["predicted_address"] == PREDICTED


def test_owner_order_is_normalized() -> None:
    item = deployment()
    reversed_owners = tuple(reversed(OWNERS))
    assert item.predict_address(reversed_owners, 2, SALT) == item.predict_address(
        OWNERS,
        2,
        SALT,
    )
    assert item.build_setup_call(reversed_owners, 2, SALT).data == item.build_setup_call(
        OWNERS,
        2,
        SALT,
    ).data


def test_versions_and_profile_surface() -> None:
    legacy = deployment(SafeVersion.V1_3_0)
    current = deployment(SafeVersion.V1_4_1)
    assert legacy.predict_address(OWNERS, 2, SALT) == current.predict_address(
        OWNERS,
        2,
        SALT,
    )
    assert legacy.to_canonical()["version"] == "1.3.0"
    assert current.to_canonical()["version"] == "1.4.1"
    data = current.to_canonical()
    assert data["chain_id"] == 1
    assert data["factory"] == FACTORY.value
    assert data["singleton"] == SINGLETON.value
    assert data["proxy_creation_code"] == CODE.hex()
    assert data["fallback_handler"] == FALLBACK.value


def test_parameter_sensitivity() -> None:
    base = deployment()
    baseline = base.predict_address(OWNERS, 2, SALT)
    variants = (
        SafeDeployment(1, SINGLETON, SINGLETON, CODE, FALLBACK, SafeVersion.V1_4_1),
        SafeDeployment(1, FACTORY, FACTORY, CODE, FALLBACK, SafeVersion.V1_4_1),
        SafeDeployment(1, FACTORY, SINGLETON, CODE + b"\x00", FALLBACK, SafeVersion.V1_4_1),
        SafeDeployment(1, FACTORY, SINGLETON, CODE, FACTORY, SafeVersion.V1_4_1),
    )
    for item in variants:
        assert item.predict_address(OWNERS, 2, SALT) != baseline
    assert base.predict_address(OWNERS, 2, b"\x22" * 32) != baseline
    assert base.predict_address(OWNERS, 3, SALT) != baseline
    assert base.predict_address(OWNERS[:2], 2, SALT) != baseline
    assert base.predict_address(tuple(reversed(OWNERS)), 2, SALT) == baseline
    assert (
        SafeDeployment(2, FACTORY, SINGLETON, CODE, FALLBACK, SafeVersion.V1_4_1)
        .predict_address(OWNERS, 2, SALT)
        == baseline
    )


def test_salt_generation() -> None:
    first = generate_salt_nonce()
    second = generate_salt_nonce()
    assert len(first) == 32
    assert len(second) == 32
    assert first != second


def test_deployment_rejects_bad_fields() -> None:
    for chain_id in (0, -1, True, "1"):
        with pytest.raises(ValidationError):
            SafeDeployment(chain_id, FACTORY, SINGLETON, CODE, FALLBACK, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for factory in (EvmAddress.zero(), "factory", None):
        with pytest.raises(ValidationError):
            SafeDeployment(1, factory, SINGLETON, CODE, FALLBACK, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for singleton in (EvmAddress.zero(), "singleton", None):
        with pytest.raises(ValidationError):
            SafeDeployment(1, FACTORY, singleton, CODE, FALLBACK, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for code in (b"", "code", bytearray(CODE), b"\x00" * (1024 * 1024 + 1)):
        with pytest.raises(ValidationError):
            SafeDeployment(1, FACTORY, SINGLETON, code, FALLBACK, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for fallback in ("fallback", None):
        with pytest.raises(ValidationError):
            SafeDeployment(1, FACTORY, SINGLETON, CODE, fallback, SafeVersion.V1_4_1)  # type: ignore[arg-type]
    for version in ("1.4.1", 1, object()):
        with pytest.raises(ValidationError):
            SafeDeployment(1, FACTORY, SINGLETON, CODE, FALLBACK, version)  # type: ignore[arg-type]
    assert SafeDeployment(1, FACTORY, SINGLETON, CODE, EvmAddress.zero(), SafeVersion.V1_4_1)


def test_rejects_bad_owner_inputs() -> None:
    item = deployment()
    for owners in (
        (),
        (OWNERS[0],),
        (OWNERS[0], OWNERS[0]),
        (OWNERS[0], EvmAddress.zero()),
        (OWNERS[0], "owner"),
        "owners",
    ):
        with pytest.raises(ValidationError):
            item.predict_address(owners, 2, SALT)  # type: ignore[arg-type]
    for threshold in (1, 4, True, "2"):
        with pytest.raises(ValidationError):
            item.predict_address(OWNERS, threshold, SALT)  # type: ignore[arg-type]
    for salt in (b"", b"\x00" * 31, b"\x00" * 33, "salt", None):
        with pytest.raises(ValidationError):
            item.build_setup_call(OWNERS, 2, salt)  # type: ignore[arg-type]


def test_setup_call_validation() -> None:
    for kwargs in (
        {"to": EvmAddress.zero(), "value": 0, "data": b"x", "predicted_address": FACTORY},
        {"to": "factory", "value": 0, "data": b"x", "predicted_address": FACTORY},
        {"to": FACTORY, "value": 1, "data": b"x", "predicted_address": FACTORY},
        {"to": FACTORY, "value": True, "data": b"x", "predicted_address": FACTORY},
        {"to": FACTORY, "value": 0, "data": b"", "predicted_address": FACTORY},
        {"to": FACTORY, "value": 0, "data": "x", "predicted_address": FACTORY},
        {"to": FACTORY, "value": 0, "data": b"x", "predicted_address": EvmAddress.zero()},
        {"to": FACTORY, "value": 0, "data": b"x", "predicted_address": "address"},
    ):
        with pytest.raises(ValidationError):
            SafeSetupCall(**kwargs)  # type: ignore[arg-type]


def test_no_network_or_hardcoded_bytecode() -> None:
    source = inspect.getsource(deployment_module)
    for marker in ("requests", "httpx", "urllib", "http://", "https://", "PrivateKey"):
        assert marker not in source
    assert "6080604052" not in source
    assert "proxy_creation_code" in source
    assert "createProxyWithNonce" in source


def test_create2_address_error(monkeypatch) -> None:
    def broken(value):
        raise ValueError("checksum")

    monkeypatch.setattr(deployment_module, "to_checksum_address", broken)
    with pytest.raises(ValidationError):
        deployment().predict_address(OWNERS, 2, SALT)
