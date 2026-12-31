"""Optional CA certificate for verifying the lock (spec 0027).

The certificate is stored as PEM in the config entry options. With it, the BLE
session verifies the issuer of the lock's certificate before the login token
is sent; a blank value keeps the unverified session.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from custom_components.danalock_ble.const import CONF_LOCK_CA


class LockCaError(ValueError):
    """The text cannot be used as the CA certificate of the lock."""


def _basic_constraints(certificate: x509.Certificate) -> x509.BasicConstraints | None:
    try:
        return certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        return None


def _parse(text: str) -> x509.Certificate:
    """Read exactly one CA certificate from PEM or base64-encoded DER."""
    try:
        if "-----BEGIN" in text:
            certificates = x509.load_pem_x509_certificates(text.encode())
        else:
            raw = base64.b64decode("".join(text.split()), validate=True)
            certificates = [x509.load_der_x509_certificate(raw)]
        # The parser reads these parts on access, so damage in them shows up
        # only here. The subject is needed later by the BLE library.
        parts = [
            (item.subject, item.public_key(), _basic_constraints(item))
            for item in certificates
        ]
    except Exception as err:
        # Damaged input raises many unrelated types here, not only ValueError.
        raise LockCaError("the text is not a readable certificate") from err
    if len(certificates) != 1:
        raise LockCaError("the text must contain exactly one certificate")
    _subject, key, constraints = parts[0]
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise LockCaError("the certificate does not hold an elliptic-curve key")
    if constraints is not None and not constraints.ca:
        raise LockCaError("the certificate is not a CA certificate")
    return certificates[0]


def _certificate(values: Mapping[str, Any]) -> x509.Certificate | None:
    text = str(values.get(CONF_LOCK_CA) or "").strip()
    if not text:
        return None
    return _parse(text)


def normalized_lock_ca_options(values: Mapping[str, Any]) -> dict[str, str]:
    """The option to store, as PEM; `{}` for a blank value (spec 0027 R2-R4)."""
    certificate = _certificate(values)
    if certificate is None:
        return {}
    return {CONF_LOCK_CA: certificate.public_bytes(Encoding.PEM).decode()}


def trust_anchor_from_options(options: Mapping[str, Any]) -> bytes | None:
    """The DER trust anchor for the BLE library, if one is configured."""
    certificate = _certificate(options)
    return None if certificate is None else certificate.public_bytes(Encoding.DER)
