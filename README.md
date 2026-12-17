# stun_probe

A feature-detecting conformance probe for a STUN server you're writing. Point
it at a running server and it tells you, test by test, what the server was
**expected** to do and what it **actually** did (down to the byte), then prints
an implementation roadmap ordered so each step unlocks the next.

It does **not** run a server. You bring your own, already listening, anywhere.

Stdlib-only Python 3.8+. No `pip install`.

```bash
python3 stun_probe.py 203.0.113.9:3478
```

## Why it exists

Hand-rolling a STUN server, the hard part isn't "does it reply" - it's the
dozen details that are easy to get subtly wrong: the port-vs-address XOR using
different masks, the IPv6 mask that changes every transaction, the length field
you must rewrite before computing MESSAGE-INTEGRITY, the comprehension-required
bit, honoring a deprecated attribute that turns your server into an
amplification reflector. This probe knows those and shows you exactly where you
land on each.

## What a result looks like

```
━━━ A-16  XOR-MAPPED-ADDRESS address XOR encoding (oracle-checked)
RFC 8489 Section 14.2   severity MUST

SENT 20 B
  0000  00 01 00 00 type 0x0001 Binding Request | len 0
  0004  21 12 a4 42 magic cookie OK
  ...
RECV 32 B  (rtt 41ms)
  0014  00 20 00 08 attr 0x0020 XOR-MAPPED-ADDRESS (req) | len 8
  0018  00 01 ec 0d
  001c  9e 05 ba 05

FIELD DIFF
  XOR-decoded IP         got 203.0.113.9   expect 203.0.113.9   ok
ORACLE  stun.l.google.com reported 203.0.113.9:54321
VERDICT  PASS  — address XOR correct
```

By default the full byte dump prints only for non-PASS results. `-v` dumps
everything, including passes.

## Verdicts

| Verdict   | Meaning |
|-----------|---------|
| `PASS`    | Matched expectation |
| `FAIL`    | Responded, but **wrong** - the highest-value signal (you built it and it's subtly broken) |
| `MISSING` | Feature simply absent (timeout, or attribute not in the response) - not a bug, just not written yet |
| `WARN`    | Violates a SHOULD, not a MUST |
| `INFO`    | Optional/observational (e.g. the NAT port-mapping note) |
| `SKIP`    | Prerequisite unmet - says exactly what to configure |

The run ends with a **SCOREBOARD** and a **ROADMAP**: a dependency-ordered list
of what to implement next, each line showing how many downstream tests it
unlocks. On a brand-new UDP-only server you'll see ~0 passing, most things
`MISSING`, and the roadmap starting at "answer a bare Binding Request".

## Tiers

- **A - Core Binding over UDP** (no prerequisites). Header/cookie/tid,
  XOR-MAPPED-ADDRESS v4 **and v6**, TLV padding and over-read safety, 420 +
  UNKNOWN-ATTRIBUTES, comprehension-required vs optional, Indications get no
  reply, FINGERPRINT, ERROR-CODE, statelessness, anti-amplification.
- **B - Authentication** (needs credentials). Short-term and long-term
  MESSAGE-INTEGRITY, SHA256, 401/438 challenges, wrong-password rejection.
- **C - TCP / TLS** (auto-skips if the port refuses). Length-prefix framing,
  coalesced and split segments, TLS on 5349.
- **D - RFC 5780 NAT behavior** (needs a dual-homed server). OTHER-ADDRESS,
  RESPONSE-ORIGIN, CHANGE-REQUEST, derived mapping/filtering behavior.

Tests for an unreachable tier auto-skip with a note on what to configure.

## The address oracle

Your probe sits behind NAT and does not know its own public IP:port - that's the
whole point of STUN - so it can't blindly trust the server's answer. Before
testing, the probe queries a known-good public STUN server (Google, falling back
to Cloudflare) **from the same socket** and uses that as ground truth. The IP is
asserted strictly; a **port** mismatch is reported as INFO with an explanation,
because address-dependent NAT mapping legitimately changes your external port
per destination (which is exactly what Tier D measures).

Over IPv6 there's usually no NAT, so your local source address is itself a
perfect oracle - no reference server needed.

`--no-reference` disables the external lookup (address checks downgrade to
structural). `--expect-public-ip IP` supplies the oracle IP yourself instead of
contacting any reference server (the absolute port then stays unverified).

## Validate the harness itself

```bash
python3 stun_probe.py --self-test
```

Runs the Tier A fundamentals against the public reference server. If something
fails here, the bug is in the **probe**, not your server. (Google's STUN only
implements basic Binding + XOR-MAPPED-ADDRESS, so self-test covers fundamentals
only.)

## Common invocations

```bash
# Basic UDP run
python3 stun_probe.py 203.0.113.9:3478

# Verbose: dump bytes for passing tests too
python3 stun_probe.py 203.0.113.9:3478 -v

# Authenticated (long-term credentials)
python3 stun_probe.py 203.0.113.9:3478 --auth-mode long-term \
    --username luca --password hunter2 --realm skype2
# ...or via env: STUN_USER / STUN_PASS / STUN_REALM

# Just two tests, with full detail
python3 stun_probe.py 203.0.113.9:3478 --only A-15,A-16 -v

# Faithful RFC 8489 Section 6.2.1 retransmit timing (slow: ~40s/test if dead)
python3 stun_probe.py 203.0.113.9:3478 --rfc-rto --only A-01

# Opt into the 100-request burst (A-38), off by default
python3 stun_probe.py 203.0.113.9:3478 --burst

# Machine-readable / committable artifacts
python3 stun_probe.py 203.0.113.9:3478 --json > report.json
python3 stun_probe.py 203.0.113.9:3478 --md STUN-REPORT.md
```

## Flags

| Flag | Effect |
|------|--------|
| `--self-test` | Validate the harness against the public reference server |
| `--auth-mode none\|short-term\|long-term\|auto` | Declare auth intent (default `auto`: infer from a 401 challenge). Unauthenticated success is INFO, never FAIL |
| `--username / --password / --realm` | Credentials (also read from `STUN_USER/STUN_PASS/STUN_REALM`) |
| `--reference HOST:PORT` | Reference oracle server (default `stun.l.google.com:19302`) |
| `--no-reference` | Contact no external server; address checks go structural |
| `--no-ipv6` | Skip IPv6 tests |
| `--tls-port N` | TLS port for Tier C (default 5349) |
| `--rfc-rto` | Use the real RFC retransmit schedule instead of the fast one |
| `--burst` | Enable the 100-sequential-request test (A-38) |
| `--only IDS` | Comma-separated test ids, e.g. `A-15,A-16` |
| `-v / --verbose` | Dump bytes for passing tests too |
| `--json` | Emit JSON on stdout (banner goes to stderr) |
| `--md FILE` | Also write a markdown report |
| `--no-color` | Disable ANSI color |

Exit code is non-zero if any **MUST**-severity check `FAIL`ed (responded but
wrong). A `MISSING` feature does not fail the exit code - it's not built yet.

## Note on timing

Default retransmit is a compressed 2-attempt schedule (250ms, 500ms) so a dead
server costs seconds, not the ~40s per test the real RFC 8489 Section 6.2.1
schedule would. Use `--rfc-rto` when you specifically want to test your server
against faithful client retransmission behavior.
