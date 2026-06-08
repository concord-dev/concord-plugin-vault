# concord-plugin-vault

Concord collector for HashiCorp Vault. v0.1.0 calls the **real Vault
HTTP API** (`/v1/sys/...`); fixture mode is the offline / CI fallback.

## Evidence types

| Type | What it actually does in live mode |
|---|---|
| `vault_seal_status` | `GET /v1/sys/seal-status`. Flags vault if not initialized, sealed, or unseal threshold `T<2`. |
| `vault_audit_devices` | `GET /v1/sys/audit`. Emits one record per device plus an `_aggregate` that fails when zero devices are enabled (audit-blind vault). |
| `vault_auth_methods` | `GET /v1/sys/auth`. Marks each method MFA-capable based on type (oidc/saml/okta/ldap/jwt/github/radius). Aggregate fails when `params.require_mfa_capable=true` (default) and none of those types is enabled. |
| `vault_policies` | `GET /v1/sys/policies/acl`. Aggregate fails when only `default` and `root` exist — meaning clients use root tokens. |

Each handler emits the canonical envelope:

```json
{
  "fetched_at": "2026-06-08T20:00:00Z",
  "seal": [
    { "name": "seal-status", "compliant": true, "detail": {"sealed": false, "threshold": 3, "shares": 5} }
  ]
}
```

## Auth

| Env var | Required | Notes |
|---|---|---|
| `VAULT_ADDR` | live mode | e.g. `https://vault.example.com:8200`. Defaults to `http://127.0.0.1:8200` |
| `VAULT_TOKEN` | live mode | Token with `read` on `sys/seal-status`, `sys/audit`, `sys/auth`, `sys/policies/acl` |
| `VAULT_NAMESPACE` | optional | Sent as `X-Vault-Namespace` header (Enterprise only) |
| `CONCORD_VAULT_FIXTURE_DIR` | offline / CI | When set, reads `<type>.json` from this directory |

`Probe()` calls `/v1/sys/health` accepting standby/sealed/uninit (200
on all of them) so a misconfigured address fails at plugin start
while a legitimately sealed/standby vault doesn't.

## Wire to a control

```yaml
spec:
  evidence:
    - id: seal
      source: vault
      type: vault_seal_status
    - id: audit
      source: vault
      type: vault_audit_devices
    - id: auth
      source: vault
      type: vault_auth_methods
      params:
        require_mfa_capable: true
```

## Status

- v0.1.0 — **real Vault HTTP API**, seal + audit + auth + policies ← current
