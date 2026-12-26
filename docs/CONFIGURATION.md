# Kubevuln Configuration Guide

This document provides comprehensive documentation for configuring Kubevuln.

---

## Table of Contents

- [Overview](#overview)
- [Configuration Methods](#configuration-methods)
- [Environment Variables](#environment-variables)
- [Configuration File Reference](#configuration-file-reference)
- [CVE Matching Mode](#cve-matching-mode)
- [Backend Services Configuration](#backend-services-configuration)
- [Credentials Configuration](#credentials-configuration)
- [Deploying the SBOM Scanner Sidecar](#deploying-the-sbom-scanner-sidecar)
- [Configuration Examples](#configuration-examples)
- [Configuration Precedence](#configuration-precedence)
- [Validation](#validation)

---

## Overview

Kubevuln uses a layered configuration system:

```
┌─────────────────────────────────────────┐
│           Environment Variables          │  ← Highest priority
├─────────────────────────────────────────┤
│         clusterData.json file           │
├─────────────────────────────────────────┤
│            Default Values               │  ← Lowest priority
└─────────────────────────────────────────┘
```

Configuration is loaded at startup from the directory specified by `CONFIG_DIR`.

---

## Configuration Methods

### Method 1: Configuration Directory (Recommended)

Create a directory with configuration files:

```bash
mkdir -p /etc/kubevuln/config

# Main configuration
cat > /etc/kubevuln/config/clusterData.json << 'EOF'
{
  "accountID": "my-account",
  "clusterName": "production"
}
EOF

# Backend services (optional)
cat > /etc/kubevuln/config/services.json << 'EOF'
{
  "version": "v2",
  "services": {
    "apiServer": "https://api.backend.com",
    "reportReceiver": "https://report.backend.com"
  }
}
EOF

# Start with config directory
CONFIG_DIR=/etc/kubevuln/config ./kubevuln
```

Outside a cluster without `POD_NAMESPACE` or a kube config, also set `KS_API_AUTH_DISABLED=true`, or kubevuln exits at startup; see
[API authentication variables](#api-authentication-variables).

### Method 2: Kubernetes ConfigMap

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: kubevuln-config
  namespace: kubescape
data:
  clusterData.json: |
    {
      "accountID": "my-account",
      "clusterName": "production",
      "storage": true,
      "scanConcurrency": 4
    }
```

Mount in your deployment:

```yaml
volumes:
  - name: config
    configMap:
      name: kubevuln-config
volumeMounts:
  - name: config
    mountPath: /etc/config
```

---

## Environment Variables

| Variable | Description | Default | Example |
|----------|-------------|---------|---------|
| `CONFIG_DIR` | Directory containing configuration files | `/etc/config` | `/app/config` |
| `OTEL_COLLECTOR_SVC` | Legacy operational OTLP endpoint alias; see [operational telemetry](OPERATIONAL_TELEMETRY.md) for discovery and precedence | _(unset)_ | `otel-collector:4317` |
| `RELEASE` | Version string for telemetry | _(empty)_ | `v1.0.0` |
| `POD_NAMESPACE` | Namespace kubevuln runs in, used for API authentication; required unless `KS_API_AUTH_DISABLED=true` | _(unset)_ | `kubescape` |
| `KS_API_AUTH_DISABLED` | `true` turns off API authentication | _(unset)_ | `true` |
| `KS_API_AUDIENCE` | Audience a caller's service-account token must carry | `kubescape.io` | `kubescape.io` |

### CONFIG_DIR

Specifies the directory where Kubevuln looks for configuration files.

```bash
export CONFIG_DIR=/path/to/config
./kubevuln
```

Expected files in this directory:
- `clusterData.json` (required) - Main configuration
- `services.json` (optional) - Backend service URLs
- `credentials` (optional) - Directory with credential files

### OTEL_COLLECTOR_SVC

Legacy alias for the operational OTLP/gRPC base endpoint. Prefer
`OTEL_EXPORTER_OTLP_ENDPOINT`. When the base variable is unset, kubevuln can
instead discover the backend's `metrics` endpoint using `API_URL`. An explicitly
empty base skips discovery; base `disable` opts out of all operational signals.
Per-signal overrides, sampling, exported-log filtering, buffer bounds, credentials,
and deployment gaps are documented in [Operational telemetry](OPERATIONAL_TELEMETRY.md).
The sandbox `OTEL_EVENTS_EXPORTER_ENDPOINT` is separate.

### API authentication variables

Every API route except `/v1/liveness`, `/v1/readiness` and `/metrics` requires a Kubernetes
service-account token, checked with a TokenReview and a SubjectAccessReview against the
API server (see [API authentication](API.md#api-authentication)). To do that kubevuln needs
`POD_NAMESPACE` and a kube config: the in-cluster one, or `KUBECONFIG`/`~/.kube/config` when
run elsewhere. At startup it also checks that it may create TokenReviews (its service account
needs the `system:auth-delegator` ClusterRole). If any of this is missing or the API server
can't be reached, it exits at startup, for example with:

```
[fatal] API auth setup failed. error: POD_NAMESPACE must be set for API auth (or set KS_API_AUTH_DISABLED=true)
```

Only the exact value `true` disables the check. Set it to run kubevuln locally without a
cluster:

```bash
CONFIG_DIR=.dev/config KS_API_AUTH_DISABLED=true ./kubevuln
```

With authentication disabled, any client that can reach port 8080 can start scans and read
their status, so do not set it in a cluster.

### RELEASE

Version identifier included in telemetry data.

```bash
export RELEASE=v1.2.3
./kubevuln
```

---

## Configuration File Reference

### clusterData.json

The main configuration file. All options can be overridden via environment variables using UPPER_SNAKE_CASE (e.g., `scanTimeout` → `SCANTIMEOUT`).

#### Required Fields

| Option | Type | Description |
|--------|------|-------------|
| `clusterName` | string | Name of the Kubernetes cluster |

Unless `keepLocal` is `true`, kubevuln also needs an account identifier for the backend it
reports to. Prefer `/etc/credentials/account` (see [Credentials Configuration](#credentials-configuration))
over `accountID` here: `accountID` (and `ACCOUNTID`) is only a fallback, used when the
credentials file has none. If neither source has one, startup fails.

#### Scanning Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `maxImageSize` | int | `536870912` | Maximum image size to scan in bytes (default: 512 MB). Must be positive: it is compared with a strict `>` against the measured size, so `0` does not mean unlimited, and a non-positive value is rejected at startup. |
| `maxSBOMSize` | int | `20971520` | Maximum SBOM size in bytes (default: 20 MB). Enforced after SBOM generation completes, not during it — Syft doesn't expose an incremental size hook, so an oversized SBOM is rejected only once it has already been built in memory. During generation, actual memory use is bounded by the memory limit of whichever container runs Syft, not by this value: the `sbom-scanner` sidecar container when `SBOM_SCANNER_SOCKET` is configured, or the main kubevuln container otherwise (in-process `SyftAdapter`). The scanner protocol carries this limit as a 32-bit value, so when the sidecar is in use a configured limit above `2147483647` (2 GiB) is clamped to that maximum and a warning is logged. The in-process adapter has no such ceiling. Must be positive: like `maxImageSize` it is compared with a strict `>`, so `0` would classify every SBOM as too large rather than meaning unlimited, and a non-positive value is rejected at startup. |
| `scanConcurrency` | int | `1` | Number of concurrent scans |
| `maxQueueDepth` | int | `0` | Maximum number of scans accepted but not yet finished (queued or running) that the HTTP controller will hold at once. `0` or a negative value means unbounded, matching the pre-existing behavior: `workerpool.Submit` never blocks, so without this a sustained burst of requests past `scanConcurrency` grows the backlog — and the registry credentials each queued job holds onto — without limit. Once set to a positive value and reached, new scan requests are rejected with `503` instead of being queued, so a caller handling that status can retry later rather than assuming the scan is in flight. This counts total pending scans (queued + running), which differs from the `kubevuln_worker_pool_queue_depth` metric (queued only, via the worker pool's own `WaitingQueueSize()`) — a scan can count against this limit while that gauge reads `0`. |
| `scanTimeout` | duration | `5m` | Timeout for SBOM generation. The scanner protocol carries this as whole seconds, so when the `sbom-scanner` sidecar is in use a sub-second value is rounded up to `1s` and any fractional part is rounded up to the next second. The in-process `SyftAdapter` applies the value exactly. |
| `scanEmbeddedSBOMs` | bool | `false` | Scan for embedded SBOMs in images |
| `vexSources` | array of objects | `[]` | External VEX feeds. Each entry requires an absolute HTTPS `url` and accepts `format`: `openvex` (default) or `csaf`. Feed-enabled scans fetch sources for each scan and bypass cached CVE reads so feed updates are picked up. |
| `scannerReadinessTimeout` | duration | `60s` | Maximum time to wait for the SBOM scanner sidecar to become ready at startup. A value of `0` or less does not mean "wait forever": it makes the readiness deadline expire immediately, causing startup to fall back to the built-in Syft scanner right away. |

Example external feed configuration:

```json
{
  "vexSources": [
    {
      "url": "https://vex.example.com/openvex.json",
      "format": "openvex"
    },
    {
      "url": "https://security.example.com/advisories/csaf.json",
      "format": "csaf"
    }
  ]
}
```

To set the feeds through the environment instead, put the same array in `VEXSOURCES` as
JSON. It replaces any `vexSources` in `clusterData.json`, goes through the same checks, and a
value that is not a JSON array fails startup. As with other variables, an empty `VEXSOURCES`
counts as unset; use `null` to clear the file's feeds from the environment:

```shell
VEXSOURCES='[{"url":"https://vex.example.com/openvex.json","format":"openvex"}]'
```

External feed URLs must use HTTPS. The fetcher blocks private, loopback, link-local, and
other non-routable destinations, including redirect targets. Source failures are reported
without failing the normal vulnerability scan.

#### Shutdown Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `shutdownTimeout` | duration | `20s` | Maximum time to wait for in-flight scans to finish when the process receives a shutdown signal; any not-yet-started, queued scans are abandoned immediately. This is added on top of the HTTP server's own fixed 5s shutdown window (hardcoded in `cmd/http/main.go`), not a replacement for it — budget `5s + shutdownTimeout` when sizing your pod's `terminationGracePeriodSeconds`. A value of `0` or less does not mean "wait forever": like `scannerReadinessTimeout`, it makes the deadline expire immediately, so the drain races the abandonment path from the start. |

#### Vulnerability Database Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `listingURL` | string | `https://grype.anchore.io/databases` | Grype vulnerability database URL |
| `cveMatchingMode` | string | `adaptive` | CPE matching policy: `off` (Grype defaults everywhere), `on` (aggressive CPE matching everywhere), or `adaptive` (CPE matching everywhere except trusted-vendor images, which fall back to Grype defaults). See [CVE Matching Mode](#cve-matching-mode). |
| `trustedVendors` | []string | `["echo","chainguard","wolfi","minimos","redhat","centos","rockylinux","almalinux"]` | Distro identifiers (as recognised by Grype's distro detection) treated as trusted vendors in `adaptive` mode. Override to add/remove vendors without a release. Via `TRUSTEDVENDORS` env var, use a comma-separated list, e.g. `TRUSTEDVENDORS=echo,chainguard`. |
| `useDefaultMatchers` | bool | `false` | **Deprecated**, kept for backward compatibility. Maps to `cveMatchingMode`: `true` -> `off`, `false` -> `on`. An explicit `cveMatchingMode` always wins. |
| `matchUpstreamKernelHeaders` | bool | `false` | Report the matches that kernel-header packages (`linux-libc-dev`, `linux-headers-*`, `linux-kbuild-*`, `kernel-headers`) get through the upstream kernel source package. Off by default, like the Grype CLI's `match-upstream-kernel-headers`. See [Kernel-header packages](#kernel-header-packages). |

#### Storage Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `storage` | bool | `false` | Enable Kubernetes storage backend (stores SBOMs/CVEs as CRDs) |
| `namespace` | string | `kubescape` | Kubernetes namespace for storage |
| `storeFilteredSbom` | bool | `false` | Store relevancy-filtered SBOMs |
| `riskAcceptance` | bool | `false` | Enable `SecurityException`/`ClusterSecurityException` CRD integration (exception matching, VEX suppression, suppression Events/metrics) — requires `storage: true` as well. See [security-exception-design.md](security-exception-design.md). If `storage` is enabled but this is left unset, matching CRDs are silently ignored: a warning is logged at startup, but no error or metric flags it, so double-check this is set before relying on `SecurityException`/`ClusterSecurityException` CRDs. |

#### Feature Flags

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `keepLocal` | bool | `false` | Don't send reports to backend (local mode) |
| `nodeSbomGeneration` | bool | `false` | Enable node-level SBOM generation |
| `partialRelevancy` | bool | `false` | Enable partial relevancy matching |
| `vexGeneration` | bool | `false` | Generate VEX (Vulnerability Exploitability eXchange) documents. Requires `storage: true`. See [VEX.md](VEX.md) for what is produced, when, and how a status is chosen. |
| `proxyRegistryMap` | map[string]string | `{}` | Maps a registry hostname to an internal mirror for image pulls, e.g. `{"docker.io": "my-mirror.example.com"}`. Applied to every SBOM-generation path (in-process and sidecar). Config keys are parsed with a `::` delimiter specifically so hostnames containing `.` are treated as a single map key instead of being split into nested keys (see #359/#361) — no special escaping needed in `docker.io`-style keys. Via `PROXYREGISTRYMAP` env var, pass the whole map as a JSON object string, e.g. `PROXYREGISTRYMAP='{"docker.io":"my-mirror.example.com"}'` (single-quote in shells so the double quotes reach the process unescaped; malformed JSON now fails config loading with an error instead of silently disabling mirroring). |

### Complete Schema

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "required": ["clusterName"],
  "properties": {
    "accountID": {
      "type": "string",
      "description": "Account identifier fallback, used only when /etc/credentials/account has none. Not required when that file supplies one, or when keepLocal is true."
    },
    "clusterName": {
      "type": "string",
      "description": "Cluster name"
    },
    "keepLocal": {
      "type": "boolean",
      "default": false
    },
    "listingURL": {
      "type": "string",
      "default": "https://grype.anchore.io/databases"
    },
    "maxImageSize": {
      "type": "integer",
      "minimum": 1,
      "default": 536870912
    },
    "maxQueueDepth": {
      "type": "integer",
      "default": 0
    },
    "maxSBOMSize": {
      "type": "integer",
      "minimum": 1,
      "default": 20971520
    },
    "namespace": {
      "type": "string",
      "default": "kubescape"
    },
    "nodeSbomGeneration": {
      "type": "boolean",
      "default": false
    },
    "partialRelevancy": {
      "type": "boolean",
      "default": false
    },
    "proxyRegistryMap": {
      "type": "object",
      "additionalProperties": { "type": "string" },
      "default": {}
    },
    "riskAcceptance": {
      "type": "boolean",
      "default": false
    },
    "scanConcurrency": {
      "type": "integer",
      "default": 1,
      "minimum": 1
    },
    "scanEmbeddedSBOMs": {
      "type": "boolean",
      "default": false
    },
    "scanTimeout": {
      "type": "string",
      "default": "5m",
      "description": "Must be positive: LoadConfig rejects a value <= 0, so unlike the other two duration fields this pattern accepts no sign and no bare 0.",
      "pattern": "^((?:[0-9]+\\.?[0-9]*|\\.[0-9]+)(ns|us|µs|ms|s|m|h))+$"
    },
    "scannerReadinessTimeout": {
      "type": "string",
      "default": "60s",
      "pattern": "^[+-]?(0|((?:[0-9]+\\.?[0-9]*|\\.[0-9]+)(ns|us|µs|ms|s|m|h))+)$"
    },
    "shutdownTimeout": {
      "type": "string",
      "default": "20s",
      "pattern": "^[+-]?(0|((?:[0-9]+\\.?[0-9]*|\\.[0-9]+)(ns|us|µs|ms|s|m|h))+)$"
    },
    "storage": {
      "type": "boolean",
      "default": false
    },
    "storeFilteredSbom": {
      "type": "boolean",
      "default": false
    },
    "cveMatchingMode": {
      "type": "string",
      "enum": ["off", "on", "adaptive"],
      "default": "adaptive"
    },
    "trustedVendors": {
      "type": "array",
      "items": { "type": "string" },
      "default": ["echo", "chainguard", "wolfi", "minimos", "redhat", "centos", "rockylinux", "almalinux"]
    },
    "useDefaultMatchers": {
      "type": "boolean",
      "default": false
    },
    "matchUpstreamKernelHeaders": {
      "type": "boolean",
      "default": false
    },
    "vexGeneration": {
      "type": "boolean",
      "default": false
    }
  }
}
```

---

## CVE Matching Mode

Kubevuln uses Grype as its scanning engine. Grype connects packages to CVEs
through two mechanisms: ecosystem/feed-based matching and CPE name-fuzzing.
CPE matching avoids false negatives but, for images whose vendor maintains an
authoritative vulnerability feed already in the Grype DB, it only adds false
positives. `cveMatchingMode` controls this trade-off.

| Mode | Behavior |
|------|----------|
| `off` | Grype defaults everywhere (CPE matching disabled). Equivalent to the legacy `useDefaultMatchers: true`. |
| `on` | CPE matching enabled everywhere (most aggressive). Equivalent to the legacy `useDefaultMatchers: false`. |
| `adaptive` **(default)** | CPE matching enabled, except when the scanned image's distro is a trusted vendor, in which case Grype defaults apply for that scan. |

### Trusted vendors

In `adaptive` mode, the per-scan decision reuses Grype's own distro detection:
Syft parses the image's `/etc/os-release` into the SBOM, and Grype maps the
release ID to a distro type. When that type is in `trustedVendors`, CPE
matching is disabled for that scan and matching relies on the vendor's
authoritative feed. The default set is `echo` (Echo.ai), `chainguard` and
`wolfi` (Chainguard), `minimos` (Minimus), `redhat` (RHEL and UBI images,
whose `/etc/os-release` ID is `rhel`), and the RHEL rebuilds `centos`,
`rockylinux` and `almalinux`, which Grype matches against Red Hat's feed. Red
Hat backports fixes into its own builds without changing the upstream version,
so a CPE match against the upstream NVD record would report a fix version the
RPM can never reach. Red Hat's feed also lists unfixed vulnerabilities, so
nothing is lost by turning CPE matching off for what its RPMs installed.
`oraclelinux` is not trusted by default: Oracle's feed only carries fixed
advisories, so CPE matching is what surfaces a vulnerability Oracle has not
patched yet.

A binary that no OS package owns (a Node.js or Go binary copied into
`/usr/local/bin`, a JDK unpacked from a tarball) is in no vendor's feed. In a
trusted-vendor scan, such binaries are still matched by CPE with the stock
matcher, as Grype's CLI defaults do, while every other package keeps CPE
matching off. A binary is unowned when it has a location and none of its
locations is in an OS package's file list (`/usr/sbin/nginx` is in the nginx
RPM's, say). That needs every file list: if an OS package that installed files
(installed size above 0) has no file list in the SBOM, because syft could not
read it from the package database or another tool left it out, or the SBOM
has no file lists at all, no binary is treated as unowned and none is matched
by CPE. Packages that installed nothing, such as `gpg-pubkey` or `basesystem`,
need no list.

Stripping an SBOM removes file lists and installed sizes. Before stripping,
the in-process scanner and sidecar compare each APK's installed size with
the total size of its recorded regular files in the image. Only an APK-only OS
inventory with matching sizes gets
`kubescape.io/sbom-import-apk-ownership: size-checked-v1`. The provenance
prefix lets earlier kubevuln writers clear the marker on replacement.
Only `kubescape.io/sbom-import-source` identifies an imported inventory.
This catches a package entry that lost one or all of its nonempty file
records while retaining its installed size. A zero-size APK can have no files.
The check assumes the recorded size is accurate and cannot detect offsetting
changes to files or metadata.

Syft can resolve a link and its target to the same path. The target counts
only toward the APK that owns the regular file, even through a chain of
directory links. Alpine's one-byte placeholder is accepted for verified empty
files and for links whose targets have verified owners. A missing file list
alone cannot explain the placeholder.
Older APKs can report disk usage in blocks instead of file sizes. The
original filesystem allocation cannot be verified from image file sizes.

A size mismatch, unresolved link or different package size accounting can
suppress CPE-only findings. Imported APK inventories and older inventories
without this check also skip the extra pass. An ordinary rescan can reuse a
stored inventory. After upgrading the scanner and sidecar, verify that the
regenerated image SBOM carries the annotation. When node-agent generates the
SBOM, upgrading kubevuln alone cannot supply that evidence. A producer that
does not perform the check leaves APK ownership unknown.

A runtime-filtered SBOM may omit the package that owns a binary. During the
scan, kubevuln checks ownership against the original inventory and matches
only binaries retained by the filter. The filtered document does not store
the original inventory. Scanning that subset alone skips the extra pass.

When APK ownership is unknown, the runtime report identifies retained
binaries whose extra match was skipped. For those package URLs, kubevuln
preserves a previous local affected OpenVEX statement if the finding is
absent from both reports. Ordinary vendor findings still follow the current
assessment. This comparison needs a package URL on the binary.

A change between checked and unchecked ownership invalidates the cached
image report, even if the tools have the same versions. A runtime scan
checks the inventory again before using a cached image report. A summary
refresh drops runtime counts with different ownership evidence until the
next runtime scan.

### Backward compatibility

The legacy `useDefaultMatchers` boolean is still honored. When
`cveMatchingMode` is not set explicitly, the boolean is mapped to a mode
(`true` -> `off`, `false` -> `on`). An explicit `cveMatchingMode` always wins.
If neither is set, the mode defaults to `adaptive`.

### Observability

When `adaptive` mode downgrades a scan to a trusted vendor's feed, the CVE
manifest is annotated with `kubescape.io/cve-matching-mode` and
`kubescape.io/vendor-trusted-match`, so the backend/UI can explain why two
similar images may show different vulnerability counts.

### Kernel-header packages

Debian and Ubuntu build `linux-libc-dev`, `linux-headers-*` and `linux-kbuild-*`
from the `linux` source package, and RHEL-like distros build `kernel-headers`
from `kernel`. Grype matches these packages indirectly, through their upstream
source package, against every kernel CVE, although they ship headers and build
tooling rather than kernel code. An image that only has `linux-libc-dev`
because a compiler toolchain pulled it in can get hundreds of such findings.

By default kubevuln ignores these matches with the same rules the Grype CLI
uses. They are listed in the CVE manifest's `ignoredMatches`, each with the rule
that ignored it, instead of in `matches`. Set `matchUpstreamKernelHeaders: true`
(or `MATCHUPSTREAMKERNELHEADERS=true`) to report them as findings again, the
equivalent of Grype's `match-upstream-kernel-headers: true`.

A match is ignored only when all its evidence comes through the upstream source
package. Matches found directly against these packages stay findings, including
when the same CVE is also filed against the source package. Grype merges the two
records into one match, and here kubevuln differs from the Grype CLI: the CLI
ignores such a merged match because one of its records is indirect, which hides
the direct one too. kubevuln reports it, with both records in its
`matchDetails`.

An external VEX document does not move an ignored kernel-header match back to
the findings, even when it lists the CVE as `affected` for that package.

The setting is part of `cveScannerVersion`: scans that ignore kernel-header
matches add the `-ignore-kernel-headers` suffix to it. A CVE manifest is reused
from the cache only when its version matches, so changing the setting causes
the next scan of each image to compute its results again. The same happens
once after upgrading to a kubevuln version with these rules, even if the
setting is left at its default: manifests stored by earlier versions carry no
suffix, so each image is scanned again on its next scan.

---

## Backend Services Configuration

Kubevuln resolves backend service URLs in this order:
1. `services.json` (if present)
2. `API_URL` service discovery
3. static `clusterData.json` values (`backendOpenAPI` + `eventReceiverRestURL`)

### services.json

Configures URLs for Kubescape backend services.

```json
{
  "version": "v2",
  "services": {
    "apiServer": "https://api.example.com",
    "reportReceiver": "https://report.example.com"
  }
}
```

| Field | Description |
|-------|-------------|
| `version` | Schema version (use `v2`) |
| `services.apiServer` | API server URL for fetching data |
| `services.reportReceiver` | Report receiver URL for sending scan results |

---

## Credentials Configuration

### Backend Credentials

Place credentials in `/etc/credentials/`:

```
/etc/credentials/
├── account    # Account ID
└── accessKey  # Access key for backend authentication
```

`account` is the primary source of the account identifier kubevuln reports to the backend
with; `accountID` in `clusterData.json` (or `ACCOUNTID` in the environment) is only used as
a fallback when this file has none. Unless `keepLocal` is `true`, one of the two must
resolve to a non-empty value or startup fails.

### Registry Credentials

Registry credentials are passed per-request in the API payload:

```json
{
  "credentialslist": [
    {
      "username": "user",
      "password": "password-or-token",
      "serveraddress": "registry.example.com"
    }
  ]
}
```

For Kubernetes, use imagePullSecrets which Kubevuln will automatically use.

---

## Deploying the SBOM Scanner Sidecar

Setting `SBOM_SCANNER_SOCKET` moves SBOM generation out of the kubevuln process and into a
second container. See [SBOM Generation Modes](ARCHITECTURE.md#sbom-generation-modes) for why
the split exists; this section is what a deployment has to get right for it to work.

Both binaries ship in the same image. `build/Dockerfile` builds `kubevuln` and `sbom-scanner`
into `/usr/bin`, and `ENTRYPOINT` is `kubevuln`, so the sidecar container runs the same image
with its command overridden to `sbom-scanner`. There is no separate image to pull or tag.

### The four things a deployment has to line up

**1. The socket path, on both sides.** The sidecar listens on `SOCKET_PATH` (default
`/sbom-comm/scanner.sock`); kubevuln dials `SBOM_SCANNER_SOCKET`. These are separate variables
and nothing validates that they agree. They must name the same path on a volume both
containers mount, since a Unix domain socket is a filesystem object.

If they disagree, kubevuln's readiness check fails and it falls back to in-process Syft. The
deployment keeps working and nothing says the sidecar is idle, which is why the verification
step below is worth doing.

**2. A shared `/tmp`, for correctness rather than convenience.** Both processes write
stereoscope temp directories under `os.TempDir()`, and both run a periodic sweep that removes
stale ones. The sweep coordinates across the two processes with a `flock` lease on a file in
that same directory (`.kubevuln-active-scan.lock`).

That coordination only holds if both containers mount the *same* volume at `/tmp`. Give them
separate `emptyDir`s and each process gets its own lock file, so neither sees the other's
lease, and one container's sweep can delete a directory the other is still cataloguing from.
The failure is a scan that fails partway through with a missing-file error, at whatever
interval the sweeps happen to collide.

The Helm chart mounts a single `tmp-dir` volume on both containers. A hand-written manifest
has to do the same.

**3. Distinct metrics ports.** Containers in a Pod share one network namespace. kubevuln binds
`:8080` and serves `/metrics` there; the sidecar defaults to `:8081` via `METRICS_ADDR`
precisely so the two do not collide. Pointing both at the same port means the sidecar fails to
bind and its `component="sidecar"` series, including
`kubevuln_temp_dir_sweep_removed_total`, are never served, while kubevuln carries on
unaffected.

**4. A memory limit that means something.** Containing OOM is the reason for the split, so the
sidecar container wants a memory limit set. `SCANNER_MEMORY_LIMIT` should be given the same
value: it is read at startup and recorded on an SBOM the scanner reports as too large, so a
result can be read back against the limit that produced it.

### Environment variables

| Variable | Container | Default | Description |
|----------|-----------|---------|-------------|
| `SBOM_SCANNER_SOCKET` | kubevuln | _(unset)_ | Socket to dial. Unset means in-process Syft. |
| `SOCKET_PATH` | sbom-scanner | `/sbom-comm/scanner.sock` | Socket to listen on. Must match the above. |
| `METRICS_ADDR` | sbom-scanner | `:8081` | Prometheus listen address. Must not collide with kubevuln's `:8080`. |
| `SCANNER_MEMORY_LIMIT` | kubevuln | _(unset)_ | Recorded on an SBOM reported as too large for the scanner. |

`scannerReadinessTimeout` (listed in the [Complete Schema](#complete-schema)) bounds how
long kubevuln waits for the sidecar at startup before falling back.

### Verifying which mode is actually running

Startup is deliberately fail-soft: if the sidecar never becomes ready within
`scannerReadinessTimeout`, kubevuln logs the failure and continues with the in-process
adapter rather than refusing to start. A deployment can therefore be running in a different
mode than its configuration suggests.

`/v1/diagnostics` reports which:

```bash
curl -s http://localhost:8080/v1/diagnostics | jq .scanMode
# "sidecar"     SBOMs are generated by the sbom-scanner container
# "in-process"  Syft is running inside kubevuln
```

Seeing `in-process` with `SBOM_SCANNER_SOCKET` set means the readiness check did not pass.
The startup log carries the reason:

```
SBOM scanner sidecar not ready after readiness timeout, falling back to in-process Syft
```

Usual causes, in the order worth checking: the two socket paths do not agree, the volume
carrying the socket is not mounted on both containers, or the sidecar container is not running
at all.

### What the sidecar does not change

Concurrency behaves differently between the two modes and this is deliberate rather than an
oversight. The in-process adapter serialises image pulls behind a mutex so concurrent scans
cannot exhaust local disk. The sidecar does not, and bounds in-flight work by the caller's
`scanConcurrency` instead. Raising `scanConcurrency` therefore has more effect on disk usage
in sidecar mode than in-process.

Everything else is unchanged: the same `maxImageSize` and `maxSBOMSize` limits apply, the same
`scanTimeout` bounds generation, and results are stored and reported identically. The scan
service holds one interface and does not know which implementation it has.

## Configuration Examples

### Local Development

Minimal configuration for local testing:

```json
{
  "accountID": "local-dev",
  "clusterName": "dev-cluster",
  "keepLocal": true,
  "scanTimeout": "10m"
}
```

### Small Cluster

For clusters with < 100 pods:

```json
{
  "accountID": "your-account",
  "clusterName": "small-cluster",
  "namespace": "kubescape",
  "storage": true,
  "scanConcurrency": 2,
  "scanTimeout": "5m",
  "maxImageSize": 536870912,
  "maxSBOMSize": 20971520
}
```

### Medium Cluster

For clusters with 100-500 pods:

```json
{
  "accountID": "your-account",
  "clusterName": "medium-cluster",
  "namespace": "kubescape",
  "storage": true,
  "scanConcurrency": 4,
  "scanTimeout": "10m",
  "maxImageSize": 1073741824,
  "maxSBOMSize": 41943040,
  "vexGeneration": true
}
```

### Large Cluster

For clusters with > 500 pods:

```json
{
  "accountID": "your-account",
  "clusterName": "large-cluster",
  "namespace": "kubescape",
  "storage": true,
  "scanConcurrency": 8,
  "scanTimeout": "15m",
  "maxImageSize": 2147483648,
  "maxSBOMSize": 52428800,
  "cveMatchingMode": "off",
  "vexGeneration": true,
  "partialRelevancy": true
}
```

### Air-Gapped Environment

For environments without internet access:

```json
{
  "accountID": "airgap-account",
  "clusterName": "airgap-cluster",
  "keepLocal": true,
  "storage": true,
  "listingURL": "http://internal-grype-db-mirror:8080/databases",
  "scanConcurrency": 2,
  "scanTimeout": "10m"
}
```

### CI/CD Pipeline

For scanning in CI/CD:

```json
{
  "accountID": "ci-account",
  "clusterName": "ci-runner",
  "keepLocal": true,
  "scanConcurrency": 1,
  "scanTimeout": "5m",
  "maxImageSize": 1073741824
}
```

---

## Configuration Precedence

Values are resolved in this order (highest to lowest priority):

1. **Environment Variables** - `SCANCONCURRENCY=4`
2. **Configuration File** - `clusterData.json`
3. **Default Values** - Built into the application

Example:

```bash
# Default is 1
# Config file sets 4
# Environment variable sets 8

# Result: 8 (env var wins)
SCANCONCURRENCY=8 CONFIG_DIR=/config ./kubevuln
```

---

## Validation

### Startup Validation

Kubevuln validates configuration at startup. Invalid configuration will prevent the service from starting.

Required fields:
- `clusterName`
- an account identifier (when `keepLocal` is `false`): `/etc/credentials/account`, falling back to `accountID`/`ACCOUNTID`

### Runtime Validation

Some configuration is validated at runtime:
- `maxImageSize` - Images larger than this are skipped
- `maxSBOMSize` - SBOMs larger than this are marked as "too large"
- `scanTimeout` - Scans exceeding this duration are terminated

### Common Validation Errors

| Error | Cause | Solution |
|-------|-------|----------|
| `load config error` | Missing or invalid `clusterData.json` | Check file exists and is valid JSON |
| `missing required field` | Required field not set | Add `clusterName` |
| `account identifier error` | No usable account identifier and `keepLocal` is `false` | Mount `/etc/credentials/account`, or set `accountID`/`ACCOUNTID`, or set `keepLocal: true` |
| `invalid duration` | Invalid `scanTimeout` format | Use format like `5m`, `1h`, `300s` |

---

## Tuning Guidelines

### Memory Usage

| Setting | Impact |
|---------|--------|
| `maxImageSize` | Higher = more memory for image download |
| `maxSBOMSize` | Higher = more memory for SBOM storage |
| `scanConcurrency` | Higher = more parallel memory usage |

**Recommendation:** Set memory limits to at least `2 * maxImageSize * scanConcurrency`

### CPU Usage

| Setting | Impact |
|---------|--------|
| `scanConcurrency` | Higher = more CPU usage |
| `cveMatchingMode` | `off`/`adaptive` = less CPU than `on` (fewer CPE matches) |

### Disk Usage

| Setting | Impact |
|---------|--------|
| `storage` | `true` = stores SBOMs/CVEs in Kubernetes |
| `storeFilteredSbom` | `true` = additional storage for filtered SBOMs |

### Network Usage

| Setting | Impact |
|---------|--------|
| `maxImageSize` | Limits download size |
| `listingURL` | DB updates (daily, ~50MB) |
| `keepLocal` | `true` = no backend communication |

---

## See Also

- [README.md](../README.md) - Main documentation
- [API.md](API.md) - API reference
- [Kubescape Helm Chart](https://github.com/kubescape/helm-charts) - Production deployment