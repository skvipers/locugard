# Operations & Deployment Guide

This guide covers safe deployment, local HTTPS/DNS setup, secret management, online SQLite backups, recovery, and rollback practices for LocuGard.

## 1. Local DNS & HTTPS (Required Even in LAN)

WebAuthn/passkeys and `__Host-` cookies require a **secure context (`https://`) with a stable hostname**. Do not deploy LocuGard over plain `http://` or raw LAN IP addresses (`192.168.x.x`).

1. **Choose a stable local hostname** under RFC 8375 `.home.arpa` (for example, `locugard.home.arpa`) or your own domain:
   - On a local router/DNS server (Pi-hole, Unbound, dnsmasq): map `locugard.home.arpa` → your server's LAN IP.
   - For single-machine local testing: add `127.0.0.1 locugard.home.arpa` to `/etc/hosts` (Linux/macOS) or `C:\Windows\System32\drivers\etc\hosts` (Windows, Administrator shell).
2. **Issue a trusted TLS certificate:**
   - Recommended options: a private local CA (e.g., `mkcert` or an internal ECDSA P-256 CA) whose root certificate is installed into your client devices' trust stores, or Let's Encrypt via DNS-01 for a real domain.
   - Include `DNS:locugard.home.arpa` in the certificate's Subject Alternative Name (SAN).
3. **Configure matching `rp_id` and `expected_origin`:**
   - `rp_id = "locugard.home.arpa"`
   - `expected_origin = "https://locugard.home.arpa:8443"` (include the port if non-443).
4. **Reverse proxy (optional):**
   - If terminating TLS in Caddy/Nginx/Traefik, pass the proxy's exact IP(s) in `trusted_proxies` so `extract_client_ip()` resolves client IPs right-to-left from `X-Forwarded-For` without trusting client-spoofed headers.

### Hybrid TLS key exchange

The quickstart server prefers `X25519MLKEM768` for TLS 1.3 when Python 3.15+
uses OpenSSL 3.5+ with that group available. It keeps OpenSSL's default groups
for older clients. This protects the shared secret on connections that negotiate
the hybrid group. The server certificate and the device and passkey signatures
use their existing algorithms.

Check the Python interpreter that starts Uvicorn with
`python -c "import ssl, sys; print(sys.version, ssl.OPENSSL_VERSION)"`.
Set `LOCUGARD_REQUIRE_HYBRID_SUPPORT=1` to fail startup if the server cannot
configure the preference. The default (`0`) logs a warning and uses the runtime
defaults when configuration is unavailable. Both settings allow classical clients.
For an embedded Uvicorn server, pass `ssl_context_factory=server_ssl_context`
from `locugard.tls` together with the certificate and key. If a reverse proxy
terminates HTTPS, configure and verify the preference there.

Verify the public endpoint with a Python 3.15+ client and a trusted CA. Use the
actual DNS name, port, and CA file. Each connection prints the negotiated group.

```python
import socket
import ssl

host = "locugard.home.arpa"
for groups in ("X25519MLKEM768", "X25519:X25519MLKEM768", "X25519"):
    ctx = ssl.create_default_context(cafile="examples/quickstart/secrets/locugard-local-ca.crt")
    ctx.set_groups(groups)
    with socket.create_connection((host, 8443), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as conn:
            print(groups, conn.version(), conn.group())
```

Expect the hybrid group twice, then X25519. Older quickstart certificates can
fail strict X.509 validation because they lack key identifiers. Verify existing
chains before migration. If necessary, arrange trusted replacement certificates
with the issuer and distribute any new trust anchor before switching servers.
The setup script reuses existing certificate files.

---

## 2. Secret Storage & Filesystem Requirements

LocuGard requires two secret materials on disk/env:

1. **TLS private key** (e.g., `server.key`)
2. **Persistent 256-bit HMAC pepper** (`LOCUGARD_AUTH_PEPPER` environment variable or `secrets/auth_pepper.key`)

> **Important filesystem warning:** Store secrets **only on an ACL-capable filesystem** (`NTFS`, `ext4`, `APFS`) with strict owner-only permissions (`chmod 0600` on Unix, or `icacls` restricted to the service user on Windows NTFS). **Never store secrets on `exFAT` or `FAT32` volumes**, which do not enforce per-user file ACLs.

- Do not rotate or delete `auth_pepper.key` casually: changing the pepper invalidates all active session hashes, refresh chains, and previously printed offline recovery codes.
- Never commit `*.key`, `*.crt`, `*.pem`, `*.sqlite3*`, `*.jsonl`, or `.env` files to version control.

---

## 3. Bootstrap & Local Console Administration

The first `owner` account can only be created from the local server console (`python -m locugard.auth_cli`):

```bash
# 1. Start bootstrap challenge (prints challenge_id and WebAuthn creation options)
python -m locugard.auth_cli \
  --data-dir ./data \
  --pepper-path ./secrets/auth_pepper.key \
  --rp-id locugard.home.arpa \
  --origin https://locugard.home.arpa:8443 \
  bootstrap-begin --name "Alice"

# 2. Complete bootstrap with the browser's WebAuthn attestation JSON
python -m locugard.auth_cli \
  --data-dir ./data \
  --pepper-path ./secrets/auth_pepper.key \
  --rp-id locugard.home.arpa \
  --origin https://locugard.home.arpa:8443 \
  bootstrap-complete \
  --challenge-id <challenge_id> \
  --name "Alice" \
  --device-name "Main-Laptop" \
  --credential-json ./cred.json \
  --hardware-binding
```

Immediately after first login:
- Generate and print/store offline **10 one-time recovery codes** in a physically secure location.
- Register a second trusted device if you plan to enable **Mode 3 (Strict)**.

---

## 4. Online Backups & Restore

Because `auth.sqlite3` runs in `WAL` mode, **never back it up by raw file copy while the server is running**. Use Python's `sqlite3.Connection.backup()` API so WAL pages are captured consistently:

```python
import sqlite3
from pathlib import Path

src = sqlite3.connect("file:./data/auth.sqlite3?mode=ro", uri=True)
dst = sqlite3.connect("./backups/auth-backup.sqlite3")
with dst:
    src.backup(dst)
dst.close()
src.close()
```

- Protect backups with the same confidentiality level as `auth.sqlite3`.
- Keep `auth_pepper.key` backed up separately in encrypted offline storage; without the matching pepper, stored recovery code hashes cannot be verified after a restore.

---

## 5. Audit Monitoring

LocuGard writes structured JSONL events to `<data_dir>/logs/auth_audit.jsonl`. Recommended operational checks:

- Alert on repeated `login_failed`, `enrollment_claim_failed`, `refresh_reuse_detected`, `sign_count_rollback`, and `action_blocked_revoked` events.
- Periodically rotate `auth_audit.jsonl` (copytruncate or restart-safe logrotate) and verify that no raw secrets, cookies, or tokens appear in log lines.

---

## 6. Safe Rollback Rules

If a deployment or upgrade misbehaves:

1. **Never bypass or disable authentication** as a "quick fix" to restore access.
2. Stop the listener and connected workers. Restore the matching offline snapshot only before accepting traffic or administrative changes on the candidate. After any new revocation, spent recovery code or policy change, keep the current database offline and roll forward with a corrected build. Restoring an older snapshot at that point can reactivate credentials.
3. If an account or device is suspected compromised during an incident, revoke the device immediately via web UI or `auth_cli` (or switch `server_policy.min_mode` to `4` to isolate to owner hardware sessions only).

## Upgrade from 0.3.0 to 0.4.0

Stop every writer before upgrading, including older CLI processes. Take an online SQLite backup and retain its matching pepper. Rehearse on an isolated copy. The first open upgrades schema 5 to 6, ends existing sessions and pending ceremonies, and clears historical hardware claims. Account IDs, key revocations and unused recovery codes survive. Clients must sign in again.

In mode 2, existing web passkeys can sign in directly. An unmanaged native installation also needs a registered passkey on its account; enroll one before cutover. For an owner already in strict mode, have an independently verified hardware key and console access ready before migration. Import the verified public key from the provisioning system on the server:

```sh
python -m locugard.auth_cli --data-dir ./data import-managed-key --public-key verified-key.pem --asset-id asset-27 --evidence-ref enrollment-239 --hardware --per-use-uv
```

The operator checks the issuing authority, validity and key-specific evidence in the managed certificate or attestation inventory. Supply the exact native PEM or WebAuthn COSE public-key bytes. Use the same asset ID for all keys on the same physical authenticator. Only specify per-use UV for a key enforcing a fresh PIN or biometric on **every signature**, including after unlock. A certificate identifying a machine alone cannot establish that property. Import is a local provisioning decision; revoke enrolled devices when trust in their evidence ends.

An existing web owner can sign in with the imported single-device key. A console recovery can replace the owner's keys with a provisioned native key. Recovery with an offline code in mode 2 also supports a new passkey: pass the WebAuthn registration response for the server's confirmation challenge as `passkey_registration` to `recovery_confirm`, alongside the replacement app key's proof. The resulting device signs in through WebAuthn. Keep the listener offline if the rehearsal fails.

For console recovery with a browser passkey, run `console-recover-passkey-begin --account-id <owner-id>` with the usual CLI data-dir, RP ID and origin. At that HTTPS origin, use a browser supporting WebAuthn JSON conversion. Paste the command's JSON output into the prompt opened by this DevTools snippet:

```js
const options = JSON.parse(prompt("Paste console registration JSON")).options;
const key = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)
});
copy(JSON.stringify(key.toJSON()));
```

Save the copied public registration response as `cred.json`. Check the account and key before running `console-recover-passkey-complete --account-id <owner-id> --device-name <label> --challenge-id <challenge-id> --credential-json cred.json` on the local console. Completion replaces the owner's prior keys, sessions and recovery codes. Modes 3?4 still require trusted hardware evidence for the replacement key.

## Upgrade from 0.4.0 to 0.4.1

Stop all workers, back up SQLite with its matching pepper, then start the new version. Schema 7 preserves accounts, devices, sessions and recovery codes. Pending action approvals and outstanding reauthentication challenges must be requested again. Historical action rows previously marked executed become `unknown` with reason `legacy_outcome_unverified`; consult dispatcher logs to reconcile them.

New action rows move from `pending` to `executing` when authorization commits. Only a successful dispatcher response sets `executed_at`. A reported failure sets `failed`. A dispatcher exception sets `unknown`. If a worker stops during dispatch, a surviving `executing` row also requires reconciliation against the downstream system. Automatic retries of these requests are disabled.
