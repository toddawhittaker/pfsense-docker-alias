# Changelog

This project uses semantic versioning. It is still on `0.x`, which means a minor
release may contain breaking changes — and `v0.2.0` and `v0.3.0` do.

## v0.3.2 — 2026-12-22

A maintenance release that updates urllib3, the HTTP library under `requests`, to
pick up four security fixes. There are no code or configuration changes, so upgrading
from `v0.3.1` needs no action.

### Why this release exists

urllib3 2.8.1 fixes four advisories published on 2026-12-15. Two of them can reach this
service; two cannot.

| CVE | Severity | Affects this service? |
|---|---|---|
| CVE-2026-141413: multi-member gzip streaming can repeat data and exhaust memory | High | **Possibly.** `requests` reads pfSense's responses through the affected code. Only a hostile pfSense, or someone able to tamper with the connection to it, could send such a response. The worst case is that the service runs out of memory and stops. |
| CVE-2026-141414: chunked responses with negative chunk sizes cause a denial of service | High | **Possibly**, in the same way and with the same worst case as the one above. |
| CVE-2026-141412: proxy headers disclosed through tunnels in low-level redirects | High | No. It needs a low-level urllib3 call this service never makes. |
| CVE-2026-141415: chunked Brotli streaming with `brotlicffi` can loop forever | Medium | No. `brotlicffi` is not installed in the image. |

With certificate verification on (the default, with `PFSENSE_CA_BUNDLE` for a
self-signed certificate), only pfSense itself can send those responses. If you run with
`PFSENSE_VERIFY_SSL=false`, anyone who can tamper with the connection can too, so this
upgrade matters more for you.

### Project housekeeping

- idna moves from 3.20 to 3.22. The service does not call it directly; it arrives
  through `requests`.
- pylint, which only runs in CI, moves from 4.1.5 to 4.2.0.

## v0.3.1 — 2026-12-05

A maintenance release that updates Alpine system packages in the image. There are no
code or configuration changes, so upgrading from `v0.3.0` needs no action.

### Why this release exists

**This service is not vulnerable to any of the CVEs below.** The `v0.3.0` image did
contain the affected package versions, though, so an image scanner (Trivy, Grype, Docker
Scout, or your registry's own scanning) may flag it. This release ships the fixed
packages so the image scans clean and those alerts stop.

| Package | CVE | In v0.3.0 | In v0.3.1 | Why this service is not affected |
|---|---|---|---|---|
| `busybox`, `busybox-binsh`, `ssl_client` | CVE-2026-140044 | 1.37.0-r31 | 1.37.0-r32 | The flaw is in BusyBox's built-in web server, which this image never starts. |
| `libssl3`, `libcrypto3` (OpenSSL) | CVE-2026-107494, CVE-2026-124709 | 3.5.9-r0 | 3.5.10-r0 | Both flaws are in OpenSSL's QUIC support. Python's `ssl` module does not use QUIC, and this service talks to pfSense over ordinary HTTPS. |

The image is still built on `python:3.15-alpine` (Python 3.15.2, Alpine 3.24.4).

### How the image stays current from now on

The fixes had been available from Alpine for a while, but Docker had not yet rebuilt the
`python:3.15-alpine` image to include them. The image build now runs
`apk upgrade`, so each release picks up Alpine's security fixes as soon as Alpine
publishes them instead of waiting for Docker.

### Project housekeeping

- pylint, which only runs in CI, moves from 4.1.4 to 4.1.5.

## v0.3.0 — 2026-11-26

One change can stop a deployment that runs today, which is why this is a minor release
rather than a patch: **the service now refuses to start if `PFSENSE_CA_BUNDLE` points at
a file with no usable certificate in it.** Such a deployment was already failing every
API call, so nothing that worked before stops working; it now fails at startup, with a
message saying why, instead of running and logging errors. If you do not set
`PFSENSE_CA_BUNDLE`, or your bundle already works, upgrading needs no action.

The image also moves to Python 3.15, one misleading log line is fixed, and the
pinned dependencies are up to date.

### Upgrading from v0.2.x

If the service exits straight after starting, check its log for this line:

```
CRITICAL - PFSENSE_CA_BUNDLE '/etc/ssl/certs/pfsense-ca.pem' could not be loaded as a CA
bundle ([X509: NO_CERTIFICATE_OR_CRL_FOUND] no certificate or crl found ...). It must be
a PEM file of certificates: the CA that signed pfSense's certificate, or that
self-signed certificate itself.
```

The usual causes are an empty file, a private key mounted in place of the certificate,
or a certificate converted to DER (binary) form. Export the CA certificate, or the
self-signed certificate, from pfSense's certificate manager again (pfSense exports PEM),
mount it at the same path, and restart.

### The image now runs Python 3.15

The base image moves from `python:3.14-alpine` to `python:3.15-alpine`. This needs no
configuration change on its own. It does change the Python and OpenSSL that make the
TLS calls to pfSense, so it was checked end to end against a real pfSense before
merging.

### The TLS hint no longer fires when pfSense is merely unreachable

The extra log line that names `PFSENSE_CA_BUNDLE` and `PFSENSE_VERIFY_SSL` now appears
only for a real certificate failure (an untrusted issuer, an expired certificate, or a
hostname mismatch). Before, it also appeared when a TLS connection was dropped
part-way through, such as a proxy whose backend was down. That told operators to
turn verification off even when it was already off. The underlying error is still
logged in every case.

### A CA bundle that cannot be loaded now stops the service at startup

`PFSENSE_CA_BUNDLE` was already checked at startup for being readable. A readable file
that contains no PEM certificate, such as an empty file, a private key, or a certificate
in DER form, used to let the service start and then fail every request. It now
exits at startup with a message naming the path and the reason. A directory of
certificates is still accepted as before.

This check proves the file holds a certificate, not that it is the right one. A valid
bundle for the wrong CA still lets the service start, and then fails each request with
a certificate error and the TLS hint, as it did before.

### Dependency updates

- `certifi` 2026.10.23 → 2026.11.20. This is the service's trust store when
  `PFSENSE_CA_BUNDLE` is not set.
- `charset-normalizer` 3.5.2 → 3.5.3.
- Development only: `pylint` 4.1.3 → 4.1.4.

`pip-audit` reports no known vulnerabilities in either requirements file.

### For contributors

- CI, the local `.venv` and the docs all use Python 3.15, matching the image.
- The pfSense test VM's smoke test (`test-env/smoke.sh`) no longer fails at random.
  Rolling back a VM snapshot also rolled back its clock by months, which made every DNS
  resolver reload stall for a minute or more. `test-env/vm.sh reset` now sets the
  clock, and the script's DNS checks no longer mistake a timeout for an answer.

## v0.2.1 — 2026-11-01

A maintenance release. There are no code or configuration changes, so upgrading from
`v0.2.0` needs no action.

### Brotli (CVE-2026-111497, "Node2Shell" / "HTTP2Shell")

**This service is not affected, and never has been.** CVE-2026-111497 is a flaw in
Google's Brotli decompression library. We checked this project and its published
images and found the following:

- Neither Python Brotli package (`brotli` or `brotlicffi`) is installed, directly or
  as a dependency of a dependency.
- The HTTP library (`urllib3`) only asks pfSense for `gzip`, `deflate` or `zstd`
  compression, so it never receives Brotli data to decode.
- A full filesystem search of the `v0.2.1`, `v0.2.0` and `v0.1.2` images finds no
  Brotli library of any kind.

If you run a scanner across your hosts, this image should not appear in its Brotli
results. If it does, please open an issue.

### Updated dependencies

Every runtime dependency is on its latest release, and the image is rebuilt on the
current `python:3.14-alpine` base (Python 3.14.10).

| Package | v0.2.0 | v0.2.1 |
|---|---|---|
| certifi (the trusted certificate list) | 2026.7.22 | 2026.10.23 |
| charset-normalizer | 3.4.9 | 3.5.2 |
| idna | 3.18 | 3.20 |
| urllib3 | 2.7.0 | 2.8.0 |
| docker | 7.2.0 | unchanged |
| requests | 2.34.2 | unchanged |

### Project housekeeping

- Dependabot alerts and security updates are now enabled for this repository, in
  addition to the weekly version updates it already had.

## v0.2.0 — 2026-08-07

The first release since `v0.1.2` (January 2025). Read the breaking changes before
upgrading, especially if you pull the `latest` tag.

### Breaking changes

**1. TLS certificate verification is now on by default.**

`v0.1.2` sent every request to pfSense with certificate verification disabled, with
no way to turn it on. This release verifies by default. Most pfSense installations
use a self-signed certificate, so if yours does, **every API call will fail after
upgrading** until you choose one of the following.

The failure is not silent. The service logs the underlying cause and then names both
settings:

```
ERROR - API call failed during 'get_all_host_overrides': ... certificate verify failed: self-signed certificate
ERROR - TLS certificate verification failed. Mount a CA bundle and set PFSENSE_CA_BUNDLE
        to its path inside the container, or set PFSENSE_VERIFY_SSL=false to skip
        verification entirely, which exposes the API token to anyone able to intercept
        the connection.
```

To keep verification on — recommended — export your pfSense CA certificate, mount it,
and point `PFSENSE_CA_BUNDLE` at it:

```yaml
environment:
  PFSENSE_CA_BUNDLE: "/etc/ssl/certs/pfsense-ca.pem"
volumes:
  - ./pfsense-ca.pem:/etc/ssl/certs/pfsense-ca.pem:ro
```

To restore the old behaviour instead, set `PFSENSE_VERIFY_SSL=false`. This is what
`v0.1.2` did on every request, but understand the trade: this service authenticates
with a pfSense API token, so anyone able to intercept the connection can present any
certificate and collect that token.

**2. Alias and host override names are capped at 253 characters.**

Names longer than RFC 1035's limit are now rejected with a warning instead of being
sent to pfSense. Each dot-separated label is also capped at 63 characters and limited
to letters, digits, and hyphens.

If an over-long alias already exists in pfSense from an earlier version of this
service, **delete it in the pfSense webGUI**, and do not wait. Such an entry is not
harmless leftover config: it makes `unbound-checkconf` fail, so the DNS resolver stops
on its next reload and every name on the firewall stops resolving. This service will
not remove the entry for you, because the same length rule that blocks creating one
also blocks removing it.

### Added

- `pfsense.dns.description` label, setting the alias description shown in the pfSense
  webGUI. Unprintable characters become spaces and the value is capped at 255
  characters.
- `PFSENSE_VERIFY_SSL` (default `true`) and `PFSENSE_CA_BUNDLE` (default unset) to
  control certificate verification. `PFSENSE_CA_BUNDLE` takes precedence. An
  unreadable bundle now stops the service at startup with a clear message rather than
  failing on every request.
- `APPLY_QUIET_SECONDS` (default `10`) and `APPLY_MAX_WAIT_SECONDS` (default `60`) to
  tune how container-event bursts are batched.
- `.env.example`, a documented template for every supported setting. Copy it to `.env`
  and fill it in; `docker compose` reads `.env` automatically. `.env` is now gitignored
  as well — the documentation has always told you to keep `PFSENSE_API_TOKEN` there,
  but nothing previously stopped that file from being committed.

### Fixed

- **A container started with `docker run --rm` now loses its alias when it stops.**
  Docker deletes such a container as it stops, and the service used to read its labels
  back from Docker at that moment. It usually lost that race: twenty containers
  stopping together left nineteen aliases behind. The alias configuration is now
  recorded when the container starts.
- **A burst of container events costs one resolver reload, not one per alias.** A
  `docker compose up` of twenty labelled services previously triggered twenty unbound
  reloads and roughly forty seconds of DNS disruption, with overlapping reloads a
  likely source of dropped updates. It now costs two. A single container start still
  applies immediately.
- **The startup scan applies once** rather than once per alias found.
- **A failed apply no longer strands changes.** A change that reached the pfSense
  configuration while its apply failed used to be forgotten, so nothing retried it and
  the alias never went live. Pending changes are now retried on a later event or at
  shutdown. This applies to the startup scan too: with `ADD_ALIASES_ON_STARTUP=true`,
  a failed startup apply used to leave every alias staged in the configuration with the
  resolver never reloaded, and nothing would retry on an idle host.
- **Applies are confirmed rather than assumed.** pfSense reloads asynchronously, so
  the request returns before the reload finishes. The service now polls until pfSense
  reports the change applied, and reports a failure if it never does.
- **Failed API calls are retried** up to three times for network-level errors.
- **A malformed or unexpected API response no longer stops the service.** An
  unrecognised response body used to raise straight out of the pfSense client and exit
  the container; it is now logged and skipped.
- **Container labels can no longer forge log records.** Externally supplied values are
  escaped before they reach a log message, so a newline in a label cannot fabricate a
  log line. Values are also length-capped.
- **A pfSense API error no longer logs the response body**, which could contain data
  not intended for the log.
- **The API token can no longer be written to the log.** If `PFSENSE_API_TOKEN` had a
  trailing newline or a leading space — what `$(cat /run/secrets/token)` and file-based
  Kubernetes secrets produce — `requests` rejected the header and raised an error with
  the token embedded in its message, which was then logged in cleartext on every single
  API call. Surrounding whitespace is now trimmed at startup, so those tokens simply
  work; anything still malformed exits at startup naming the variable but never the
  value; and that class of error is never logged with its message.
- **Redirects are no longer followed, and a redirected call fails.** `requests` strips
  only the `Authorization` header across a cross-host redirect, so this service's
  `X-API-Key` was being re-sent — a redirect from the firewall's web tier could hand a
  live API token to another host, including over plain HTTP, even with certificate
  verification enabled. pfSense's API does not redirect, so a redirect is now treated
  as a misconfiguration and the call is abandoned.
- **The service survives a SIGTERM with work in flight**, flushing staged changes
  before exit.

### Changed

- Base image moved from `python:3.12-alpine` to `python:3.14-alpine`.
- **pip is removed from the runtime image.** Nothing at run time used it, and it carried
  a vendored dependency manifest that image scanners flagged for packages unreachable
  here — one of them, `setuptools`, was not even installed. The image now scans clean,
  and a container that mounts the Docker socket no longer ships a package installer.
  If you were running `pip` inside this container, it is no longer present.
- The published image is now the exact image CI smoke-tested, rather than a rebuild
  of it, and `:latest` moves only for a plain `vX.Y.Z` tag. A pre-release such as
  `v0.3.0-rc1` publishes under its own tag and leaves `:latest` untouched, so tracking
  `:latest` will not put you on a release candidate.
- Runtime dependencies updated; the pinned set is free of known CVEs as of this
  release, and CI fails on any new advisory.
- Added `CONTRIBUTING.md` and `test-env/`, which builds a throwaway pfSense VM so
  changes can be tested end to end against a real firewall.

## v0.1.2 and earlier

Not documented here. See the commit history.
