"""Optional CA certificate for verifying the lock (spec 0027)."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from custom_components.danalock_ble.const import CONF_LOCK_CA
from custom_components.danalock_ble.lock_ca import (
    LockCaError,
    normalized_lock_ca_options,
    trust_anchor_from_options,
)
from tests.conftest import (
    PASSWORD,
    SERIAL_NORMALIZED,
    USERNAME,
    CloudHandler,
    setup_entry,
)
from tests.test_config_flow import submit, submit_options
from tests.test_control import install_fake_lock

REFRESH = {"refresh_period_hours": 12, "refresh_jitter_hours": 6}


def make_certificate(*, ca: bool | None = None, key: Any = None) -> x509.Certificate:
    """A synthetic self-signed certificate; `ca=None` leaves out the basic
    constraints extension."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic CA")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2020, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2099, 1, 1, tzinfo=UTC))
    )
    if ca is not None:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    return builder.sign(key, hashes.SHA256())


def pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


# --- parsing (R2-R4) ---


@pytest.mark.parametrize("values", [{}, {CONF_LOCK_CA: ""}, {CONF_LOCK_CA: " \n "}])
def test_blank_value_means_no_ca(values: dict[str, Any]) -> None:
    assert normalized_lock_ca_options(values) == {}
    assert trust_anchor_from_options(values) is None


@pytest.mark.parametrize("ca", [None, True])
def test_pem_is_accepted(ca: bool | None) -> None:
    certificate = make_certificate(ca=ca)
    options = normalized_lock_ca_options({CONF_LOCK_CA: f"\n{pem(certificate)}\n"})
    assert options == {CONF_LOCK_CA: pem(certificate)}
    assert trust_anchor_from_options(options) == der(certificate)


def test_base64_der_is_stored_as_pem() -> None:
    certificate = make_certificate()
    wrapped = base64.encodebytes(der(certificate)).decode()
    options = normalized_lock_ca_options({CONF_LOCK_CA: wrapped})
    assert options == {CONF_LOCK_CA: pem(certificate)}


def test_only_the_certificate_is_kept_from_the_pasted_text() -> None:
    """A private key pasted along with the certificate is not stored (R2)."""
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = make_certificate(key=key)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    options = normalized_lock_ca_options({CONF_LOCK_CA: private + pem(certificate)})
    assert options == {CONF_LOCK_CA: pem(certificate)}


@pytest.mark.parametrize(
    "text",
    [
        "not a certificate",
        "Zm9v",
        "żółw",
        "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
    ],
)
def test_text_without_a_certificate_is_rejected(text: str) -> None:
    with pytest.raises(LockCaError):
        normalized_lock_ca_options({CONF_LOCK_CA: text})


# One damaged spot per certificate part. The parser reports each of them with a
# different exception, some only when that part is read.
DAMAGE = {
    "version": (b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x07"),
    "curve": (bytes.fromhex("2a8648ce3d030107"), bytes.fromhex("2a8648ce3d03017f")),
    "public key": (b"\x03\x42\x00\x04", b"\x03\x42\x00\x09"),
    "constraints": (b"\x30\x03\x01\x01\xff", b"\x30\x03\x01\x02\xff"),
    "subject": (b"Synthetic CA", b"\xffynthetic CA"),
    "subject type": (b"\x0c\x0cSynthetic CA", b"\x0d\x0cSynthetic CA"),
}


def damaged(part: str) -> str:
    """A CA certificate with one damaged part, as base64-encoded DER."""
    intact, broken = DAMAGE[part]
    raw = der(make_certificate(ca=True))
    assert intact in raw
    return base64.b64encode(raw.replace(intact, broken)).decode()


@pytest.mark.parametrize("part", DAMAGE)
def test_damaged_certificate_is_rejected(part: str) -> None:
    with pytest.raises(LockCaError):
        normalized_lock_ca_options({CONF_LOCK_CA: damaged(part)})


def test_several_certificates_are_rejected() -> None:
    text = pem(make_certificate()) + pem(make_certificate())
    with pytest.raises(LockCaError, match="exactly one"):
        normalized_lock_ca_options({CONF_LOCK_CA: text})


def test_certificate_marked_as_not_a_ca_is_rejected() -> None:
    """The likely mistake: pasting the lock's own certificate (R3)."""
    with pytest.raises(LockCaError, match="not a CA"):
        normalized_lock_ca_options({CONF_LOCK_CA: pem(make_certificate(ca=False))})


def test_non_elliptic_curve_key_is_rejected() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(LockCaError, match="elliptic-curve"):
        normalized_lock_ca_options({CONF_LOCK_CA: pem(make_certificate(key=key))})


# --- options dialog (R1, R3, R4, R9) ---


def suggested_ca(result: dict[str, Any]) -> str | None:
    """The certificate text the form shows to the user."""
    for marker in result["data_schema"].schema:
        if marker == CONF_LOCK_CA:
            return (marker.description or {}).get("suggested_value")
    raise AssertionError("the form has no CA certificate field")


async def test_options_flow_stores_the_ca(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    certificate = make_certificate()
    entry = await setup_entry(hass, monkeypatch, CloudHandler())

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert not suggested_ca(result)
    result = await submit_options(
        hass, result, {**REFRESH, CONF_LOCK_CA: pem(certificate)}
    )

    assert result["type"] == FlowResultType.CREATE_ENTRY
    assert entry.options == {**REFRESH, CONF_LOCK_CA: pem(certificate)}


async def test_options_flow_shows_and_clears_the_stored_ca(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cleared field is missing from the submission and removes the CA (R4)."""
    text = pem(make_certificate())
    entry = await setup_entry(
        hass, monkeypatch, CloudHandler(), options={CONF_LOCK_CA: text}
    )

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert suggested_ca(result) == text
    result = await submit_options(hass, result, REFRESH)

    assert result["type"] == FlowResultType.CREATE_ENTRY
    assert entry.options == REFRESH


@pytest.mark.parametrize(
    "text", ["nonsense", damaged("version")], ids=["nonsense", "damaged"]
)
async def test_options_flow_reports_an_invalid_ca_and_keeps_the_input(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    entry = await setup_entry(hass, monkeypatch, CloudHandler())

    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await submit_options(hass, result, {**REFRESH, CONF_LOCK_CA: text})

    assert result["type"] == FlowResultType.FORM
    assert result["errors"] == {CONF_LOCK_CA: "invalid_lock_ca"}
    assert suggested_ca(result) == text
    assert entry.options == {}


async def test_options_flow_keeps_a_valid_ca_next_to_an_invalid_proxy(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An error elsewhere in the form does not lose the certificate (R9)."""
    text = pem(make_certificate())
    entry = await setup_entry(hass, monkeypatch, CloudHandler())

    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await submit_options(
        hass, result, {**REFRESH, CONF_LOCK_CA: text, "proxy_host": "http://bad/"}
    )

    assert result["type"] == FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_proxy"}
    assert suggested_ca(result) == text


# --- setup (R5, R6, R8) ---


async def test_setup_passes_the_ca_to_the_lock_session(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    certificate = make_certificate()
    fake_class = install_fake_lock(monkeypatch)
    entry = await setup_entry(
        hass, monkeypatch, CloudHandler(), options={CONF_LOCK_CA: pem(certificate)}
    )

    assert SERIAL_NORMALIZED in entry.runtime_data.controls
    assert fake_class.instances
    for facade in fake_class.instances:
        assert facade.kwargs["trust_anchor"] == der(certificate)
        assert facade.insecure is False


async def test_corrupted_stored_ca_stops_the_setup(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A broken value never falls back to an unverified session (R8)."""
    fake_class = install_fake_lock(monkeypatch)
    entry = await setup_entry(
        hass, monkeypatch, CloudHandler(), options={CONF_LOCK_CA: "corrupted"}
    )

    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert not fake_class.instances


async def test_ca_saved_while_the_setup_waits_for_the_cloud_is_used(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The update listener does not exist yet, so nothing reloads the entry:
    the setup itself must pick up the new value (R5)."""
    certificate = make_certificate()
    fake_class = install_fake_lock(monkeypatch)
    cloud = CloudHandler()

    def save_the_ca_during_the_request(request: httpx.Request) -> httpx.Response:
        (entry,) = hass.config_entries.async_entries("danalock_ble")
        if CONF_LOCK_CA not in entry.options:
            hass.config_entries.async_update_entry(
                entry, options={CONF_LOCK_CA: pem(certificate)}
            )
        return cloud(request)

    entry = await setup_entry(hass, monkeypatch, save_the_ca_during_the_request)

    assert entry.state is ConfigEntryState.LOADED
    assert fake_class.instances[-1].kwargs["trust_anchor"] == der(certificate)
    assert fake_class.instances[-1].insecure is False


@pytest.mark.parametrize("flow", ["reauth", "reconfigure"])
async def test_ca_survives_a_new_login(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, flow: str
) -> None:
    """A new login must not silently turn the verification off."""
    options = {CONF_LOCK_CA: pem(make_certificate())}
    fake_class = install_fake_lock(monkeypatch)
    entry = await setup_entry(hass, monkeypatch, CloudHandler(), options=options)

    result = await getattr(entry, f"start_{flow}_flow")(hass)
    result = await submit(hass, result, {"username": USERNAME, "password": PASSWORD})

    assert result["reason"] == f"{flow}_successful"
    assert entry.options == options
    assert fake_class.instances[-1].insecure is False
