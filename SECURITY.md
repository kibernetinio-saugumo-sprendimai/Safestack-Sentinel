# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.0-rc.1` (`1.0.x` RC) | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Do **not** open a public issue with unpatched vulnerabilities, host audit reports, listening socket outputs, or credentials.

1. Report vulnerabilities privately to the SafeStack maintainers with:
   - Affected commit or tag (`git rev-parse HEAD` / version)
   - Reproduction steps
   - Impact assessment and trust boundary affected
   - Minimal remediation proposal (if available)
2. Allow time for verification, fix, and coordinated release before public disclosure.

## Threat Model & Scope Limits

See [`docs/SECURITY.md`](docs/SECURITY.md) for the full trust model, privacy guarantees, and observation coverage limits.
