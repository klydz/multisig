from __future__ import annotations

import pytest

from multisig_escrow.core import ValidationError
from multisig_escrow.evm import EvmAddress

EIP55 = (
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
)


def bad_checksum(value: str) -> str:
    body = value[2:]
    index = next(
        position
        for position, char in enumerate(body)
        if char.isalpha() and char.islower()
    )
    return "0x" + body[:index] + body[index].upper() + body[index + 1 :]


def test_eip55_vectors() -> None:
    for value in EIP55:
        address = EvmAddress.parse(value)
        assert address.value == value
        assert address.checksum() == value
        assert address.display() == value
        assert address.to_canonical() == value
        assert str(address) == value
        assert len(address.to_bytes()) == 20
        assert not address.is_zero()


def test_address_normalizes_case() -> None:
    for value in EIP55:
        lower = EvmAddress.parse(value.lower())
        upper = EvmAddress.parse("0x" + value[2:].upper())
        assert lower.value == value
        assert upper.value == value
        assert EvmAddress(value.lower()) == EvmAddress(value)


def test_address_rejects_bad_checksum() -> None:
    for value in EIP55:
        with pytest.raises(ValidationError):
            EvmAddress.parse(bad_checksum(value))


def test_zero_address() -> None:
    zero = EvmAddress.zero()
    assert zero.value == "0x" + "00" * 20
    assert zero.is_zero()
    assert zero.to_bytes() == b"\x00" * 20
    assert EvmAddress.parse(zero.value).is_zero()
    assert zero.checksum() == zero.value
    assert zero.display() == zero.value


def test_address_rejects_bad_shapes() -> None:
    good = EIP55[0]
    invalid = (
        good[:-1],
        good + "0",
        "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0X5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe!",
        " 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed ",
        "",
        123,
        None,
    )
    for value in invalid:
        with pytest.raises(ValidationError):
            EvmAddress.parse(value)  # type: ignore[arg-type]


def test_address_checksum_errors(monkeypatch) -> None:
    from multisig_escrow.evm import addresses as module

    address = EvmAddress.parse(EIP55[0])

    def broken(value):
        raise RuntimeError("checksum")

    monkeypatch.setattr(module, "to_checksum_address", broken)
    with pytest.raises(ValidationError):
        EvmAddress.parse(EIP55[0])
    with pytest.raises(ValidationError):
        address.checksum()
