# 0027 — Optional CA certificate for verifying the lock

- **Status:** draft (external contribution; needs the maintainer's approval)
- **Scope:** `custom_components/danalock_ble/lock_ca.py` (new),
  `custom_components/danalock_ble/const.py`,
  `custom_components/danalock_ble/config_flow.py`,
  `custom_components/danalock_ble/control.py`,
  `custom_components/danalock_ble/__init__.py`,
  `custom_components/danalock_ble/translations/{en,ru}.json`,
  `README.md`, and the `manifest.json` version.

## Summary

Add an optional setting that holds the CA certificate which issued the lock's
certificate. With it, every BLE session verifies the lock before the login
token is sent. Without it, sessions work exactly as before.

## Motivation

Sessions run in insecure mode (spec 0006 R3): the serial in the lock's
certificate is checked, its issuer is not. Anyone can create a certificate
with the right serial, so a device impersonating the lock can capture the
login token. `pydanalock-ble` already verifies the issuer when it gets a
`trust_anchor`; the integration only has to pass one.

A CA certificate is public by design: it holds a public key and a signature,
no private key. The user supplies it, so nothing is added to this repository.

## Requirements

- R1 (MUST) Add the optional entry option `lock_ca_certificate`, available in
  the options dialog as a multi-line text field.
- R2 (MUST) Accept one X.509 certificate as PEM or as base64-encoded DER, and
  store it as PEM. Nothing but the certificate is stored, even when the pasted
  text holds more.
- R3 (MUST) Reject with the `invalid_lock_ca` error on that field: text that is
  not a certificate, a damaged certificate, more than one certificate, a key
  that is not an elliptic-curve key, and a certificate explicitly marked as not
  being a CA (such as the lock's own certificate). A certificate without the
  basic constraints extension is accepted.
- R4 (MUST) A blank field removes the option.
- R5 (MUST) With the option set, every session of every lock of the entry uses
  `trust_anchor=<DER>` and `insecure=False`, including sessions created after
  a key refresh. A value saved while the setup is still waiting for the cloud
  counts too.
- R6 (MUST) Without the option, sessions keep `trust_anchor=None` and
  `insecure=True`.
- R7 (MUST) When verification fails, the command fails with an error stating
  that the lock could not be verified and that the login token was not sent.
  There is no fallback to insecure mode.
- R8 (MUST) An invalid stored value stops the entry setup with
  `ConfigEntryError`; it never falls back to insecure mode.
- R9 (MUST) After a rejected submission the form keeps the submitted
  certificate text.
- R10 (MUST) English and Russian translations; `manifest.json` `version`
  `0.11.0`; no library pin changes.

## Design

`lock_ca.py` owns parsing, in the same shape as `proxy.py` (spec 0026):

- `normalized_lock_ca_options(values) -> dict[str, str]` returns `{}` for a
  blank value or the normalized PEM; invalid input raises `LockCaError`.
- `trust_anchor_from_options(options) -> bytes | None` returns the DER for the
  library.

`async_setup_entry` checks the option before the cloud requests, so a broken
value fails early, and reads the anchor right before it builds the
`DanalockControl` objects: the update listener is registered only after that.
The control builds its facade in one place, so the constructor and `set_key`
cannot differ. Changing the option reloads the entry through the existing
update listener.

The form field uses a suggested value instead of a default; a default would be
filled in again when the user clears the field.

The library verifies the certificate during the handshake, before the client
key exchange and the login, so a rejected lock never receives the token.

## API

No library API changes; `trust_anchor` exists in `pydanalock-ble==0.10.0`.

## Test plan

- `tests/test_lock_ca.py`: parsing (PEM, base64 DER, blank, surrounding text),
  every rejection of R3, the options dialog (store, clear, error, kept input),
  setup with the option, with a corrupted value, and with a value saved during
  the setup, and the option after reauth and reconfigure.
- `tests/test_control.py`: facade arguments with and without an anchor, after a
  key refresh, and the error text for a failed verification.
- Certificates are generated at test time.

## Acceptance criteria

- With a matching CA certificate the lock can be operated; with another one
  every command fails before the login.
- Without the option nothing changes for existing entries.
- The local gate, `hassfest`, and `hacs/action` are green.

## Out of scope

- Shipping a CA certificate with the integration.
- Pinning the certificate of an individual lock.
- Different CA certificates for the locks of one account.
