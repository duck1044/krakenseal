# Security Policy

KrakenSeal enforces approval gates, hook guards and snapshots, so a bypass is a
security issue, not a normal bug. Please report it privately.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No (superseded by 2.0.0) |

## How to report a vulnerability

1. Open the **Security** tab of this repository and choose
   **Report a vulnerability** (GitHub private advisory). This keeps the report
   private and visible only to the maintainer.
2. If you cannot use GitHub advisories, send a direct message to
   [@duck_1044 on X](https://x.com/duck_1044) and ask for a private channel
   before sharing details.

Please do not open a public issue, and do not post proof-of-concept code publicly
before a fix is released.

## What to include

- Affected version (`krakenseal doctor` prints it) and operating system.
- The exact command or MCP call that bypasses the guard.
- What the guard was expected to do, and what it did instead.
- A minimal reproduction, ideally a short script or test case.

## Response expectations

- Acknowledgement within 72 hours.
- An assessment of severity and a fix plan within 7 days.
- Credit in the release notes unless you ask to stay anonymous.

## In scope

- Bypassing plan or delivery approval, self-approval, or nonce single-use checks.
- Hook guard escape through shell chaining, path traversal, cross-CWD access or
  secret reads.
- TOCTOU gaps between verification and execution.
- Forged or replayed approval signatures.
- Leaking secrets, transcripts or `.krakenseal` state to an agent or a log.
- Gate UI authentication bypass on `127.0.0.1`.

## Out of scope

- Attacks that require an already-compromised operating-system account with write
  access to the project directory.
- Denial of service through pathological project size.
- Issues in third-party agents or MCP clients themselves.
