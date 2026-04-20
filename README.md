# valtik-well-known-audit

Enumerate and audit every standardized `/.well-known/` resource on a target domain.

Scores each resource on:

- **Present + well-formed** — good.
- **Present + malformed** — integrity issue.
- **Present + oversharing** — recon leverage (leaked bundle IDs, weak OIDC algs, etc).
- **Absent but recommended** — info.

Optionally chains into follow-on recon:

- OIDC issuer → fetch `jwks_uri`, cross-check declared algorithms against published keys, flag weak algs.

Based on [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615) and the [IANA Well-Known URI registry](https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml).

## Install

```bash
# Run without installing
npx valtik-well-known-audit example.com

# Install globally
npm i -g valtik-well-known-audit
well-known-audit example.com
```

Requires Node 20+.

## Usage

```
Usage: valtik-well-known-audit <domain> [options]

Arguments:
  domain           Target domain (e.g., example.com). https:// added if missing.

Options:
  --resources <list>   Comma-separated resources to probe (default: all)
  --extended           Also probe non-well-known companion files (robots.txt, humans.txt, etc.)
  --json               Machine-readable output
  --fail-on <level>    Exit non-zero on severity >= (info|low|medium|high|critical)
  --chain-oidc         If openid-configuration is found, chain-fetch JWKS + key alg overlap check
  --timeout <s>        Per-request timeout (default: 5)
  --rate-delay <ms>    Delay between requests (default: 1000)
  --user-agent <ua>    Default: valtik-well-known-audit/0.1.0
  --help               Show help
```

### Examples

```bash
# Full audit, human output
npx valtik-well-known-audit example.com

# Machine-readable, pipe through jq
npx valtik-well-known-audit example.com --json | jq '.findings'

# CI gate: exit non-zero if any high+ severity
npx valtik-well-known-audit example.com --chain-oidc --fail-on high

# Only check security.txt and AASA
npx valtik-well-known-audit example.com --resources security.txt,apple-app-site-association

# Include companion files (robots.txt, humans.txt, sitemap.xml)
npx valtik-well-known-audit example.com --extended
```

## Sample output

```
WELL-KNOWN AUDIT  target: https://example.com

  Probed 22 resources — 5 present, 17 absent

  Present (5):
    ✓ /.well-known/security.txt                    well-formed, expires 2027-04-17
    ✓ /.well-known/change-password                 302 -> /account/security
    ✓ /.well-known/openid-configuration            issuer https://example.com, 3 algs
    ⚠ /.well-known/apple-app-site-association     3 app ID(s)
    ⚠ /.well-known/jwks.json                      12 key(s)

  Absent but recommended (3):
    · /.well-known/mta-sts.txt                     SMTP MTA Strict Transport Security policy.
    · /.well-known/ai.txt                          AI crawler opt-out declaration.
    · /.well-known/brand-indicators-for-message-identification  BIMI logo declaration.

  Findings (2):
    [MEDIUM]   Oversharing via AASA: internal / unreleased bundle IDs exposed
               /.well-known/apple-app-site-association
               Evidence: ABCD.com.example.internal-dev, ABCD.com.example.unreleased-feature
               Fix: Remove app IDs you do not want public from apple-app-site-association.

    [LOW]      JWKS contains 12 keys
               /.well-known/jwks.json
               Evidence: 12 JWK entries
               Fix: Rotate keys on a schedule and prune old keys after all issued tokens expire.
```

## Resource registry

The embedded registry ships 20+ standardized resources plus optional companion files.

| Resource | RFC / Spec | Why it matters |
|---|---|---|
| `/.well-known/security.txt` | RFC 9116 | Vulnerability disclosure contact + policy. Required `Contact` + `Expires`. |
| `/.well-known/change-password` | W3C | Password manager deep-link target. |
| `/.well-known/openid-configuration` | OIDC Discovery 1.0 | OpenID Provider metadata. Weak algorithms = auth bypass surface. |
| `/.well-known/oauth-authorization-server` | RFC 8414 | OAuth 2.0 server metadata. Flags open dynamic client registration + weak token endpoint auth algorithms. |
| `/.well-known/jwks.json` | RFC 7517 | Public keys. Flags HS-family keys in a public JWKS (misconfig), weak RSA moduli, excessive key counts. |
| `/.well-known/mta-sts.txt` | RFC 8461 | Email transport security policy. Validates `version: STSv1`, `mode`, `max_age`. |
| `/.well-known/assetlinks.json` | Android Digital Asset Links | Flags internal / dev / staging package names exposed in production. |
| `/.well-known/apple-app-site-association` | Apple Universal Links | **Bundle ID oversharing.** This is the Apple pattern that leaked unreleased product names — a public AASA discloses every app ID linked to the domain. |
| `/.well-known/matrix/server` | Matrix Spec | Federation server discovery. |
| `/.well-known/matrix/client` | Matrix Spec | Matrix client discovery. |
| `/.well-known/webfinger` | RFC 7033 | User/account discovery. Flags lazy 200 responses without `resource=` param (enumeration surface). |
| `/.well-known/dnt-policy.txt` | EFF DNT Policy | DNT compliance declaration. |
| `/.well-known/gpc.json` | W3C Global Privacy Control | GPC support declaration. |
| `/.well-known/nodeinfo` | NodeInfo Protocol | Fediverse node info. |
| `/.well-known/host-meta` | RFC 6415 | Web host metadata (XML/XRD). |
| `/.well-known/host-meta.json` | RFC 6415 | Web host metadata (JSON). |
| `/.well-known/brand-indicators-for-message-identification` | BIMI | Brand logo declaration for email clients. |
| `/.well-known/traffic-advice` | Chrome Private Prefetch Proxy | Prefetch traffic advice. |
| `/.well-known/acme-challenge/*` | RFC 8555 | ACME HTTP-01 challenge path. **Flags a 200 on an arbitrary token** — indicates a misconfigured reverse proxy that could let an attacker complete an ACME challenge and mint certificates. |
| `/.well-known/pki-validation/*` | CAB Forum BR | CA domain validation. Similar attack surface to `acme-challenge`. |
| `/.well-known/ai.txt` | ai.txt (2024+) | AI crawler opt-out. |
| `/security.well-known` | legacy | Legacy location. Should not exist — flag if it does. |

Companion files (with `--extended`):

- `/robots.txt` — flags `Disallow:` lines that advertise admin / internal / staging paths.
- `/humans.txt` — credits file.
- `/sitemap.xml` — site map.

## Oversharing heuristics

For every present resource we run a per-resource check. Highlights:

- **AASA** — flags app IDs matching `internal|dev|test|staging|qa|debug|beta|unreleased|prototype|experimental|sandbox|alpha`.
- **assetlinks.json** — same, for Android package names.
- **OpenID Configuration** — flags `HS256|HS384|HS512|none|RS1` in `id_token_signing_alg_values_supported`. Algorithm confusion surface.
- **OAuth AS metadata** — flags open `registration_endpoint` and weak token endpoint auth algs.
- **JWKS** — flags HS-family keys in a supposedly-public JWKS, RSA keys under 2048 bits, more than 10 keys (rotation hygiene).
- **security.txt** — flags missing `Contact`, missing/expired/near-expiry `Expires`, Contact addresses referencing internal-looking hosts.
- **MTA-STS** — validates `version: STSv1`, presence of `mode` and `max_age`.
- **ACME challenge** — flags 200 on probed arbitrary tokens (a reverse proxy bug that can enable CA trick / TLS cert hijacking).
- **WebFinger** — flags 200 on bare request (should 400 when `resource=` missing).
- **robots.txt** (with `--extended`) — flags `Disallow:` entries pointing at admin / internal / staging / private / debug paths.

## OIDC chain (`--chain-oidc`)

When `--chain-oidc` is set and `/.well-known/openid-configuration` was fetched successfully, the tool additionally:

1. Fetches `jwks_uri`.
2. Flags if `jwks_uri` is unreachable or serves invalid JSON.
3. Cross-checks every alg in `id_token_signing_alg_values_supported` against the actual key material — flags algorithms declared without a corresponding key family.
4. Flags weak algorithms in the declared list.

## Exit codes

- `0` — success (no findings at or above `--fail-on`)
- `1` — one or more findings at or above `--fail-on`
- `2` — invocation error (bad arguments, invalid target)

## Read-only

This tool is strictly read-only. It never writes to the target, never submits forms, never attempts authenticated actions. It only performs `GET` requests to standardized well-known paths.

## License

MIT © 2026 Valtik Studios LLC
