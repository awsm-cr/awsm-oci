# awsm-oci

> [!WARNING]
> **Experimental.** It has known **credential leak and digest verification bugs**. Do not use it with real credentials.

[![CI](https://github.com/awsm-cr/awsm-oci/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-oci/actions/workflows/ci.yml)

Zero-dependency pure-Crystal **OCI Distribution Spec v1.1** registry client for pulling and pushing WebAssembly modules and components (`ghcr.io`, Docker Hub, Quay, Harbor, Zot, and private registries).

## Features

- **Zero External Dependencies**: Built exclusively on the Crystal standard library (`http/client`, `json`, `digest/sha256`, `uri`, `base64`, `sync`).
- **OCI Image Reference Parser (`Awsm::Oci::Reference`)**:
  - Parses registry, repository, tag, and digest references (e.g. `ghcr.io/awsm-cr/hello:v1.0.0`, `localhost:5000/my/app:latest`, `registry.example.com:8443/ns/pkg@sha256:...`).
  - Automatic `:latest` default tag and optional Docker Hub (`registry-1.docker.io` / `library/<name>`) normalization.
  - Strict OCI grammar validation with typed `InvalidReferenceError`.
- **Standard Wasm OCI Media Types & Manifest Models**:
  - CNCF WebAssembly OCI media types (`application/vnd.wasm.config.v1+json`, `application/vnd.wasm.config.v0+json`, `application/vnd.wasm.content.layer.v1+wasm`, `application/vnd.wasm.component.v1+wasm`, `application/vnd.oci.image.manifest.v1+json`, `application/vnd.oci.empty.v1+json`).
  - JSON-serializable `Descriptor`, `Manifest`, `WasmConfig`, and `WasmComponentMetadata`.
- **Automatic Registry Authentication**:
  - RFC 6750 / Docker Registry Token Auth `WWW-Authenticate: Bearer` challenge parser.
  - Transparent `401 Unauthorized` challenge-response token exchange with optional `BasicAuth` credentials.
  - Thread-safe token caching per `(registry, scope)` backed by `Sync::RWLock` (multi-threading `-Dmt` safe).
- **Cryptographic Integrity & Full Registry Operations**:
  - `pull` fetches the manifest, locates the Wasm component or module layer, downloads the blob (following cross-host redirects safely), and verifies its SHA-256 digest (raising `DigestMismatchError` on tampering).
  - `push` uploads the Wasm config and layer blobs (skipping existing blobs via `HEAD`, supporting both single-request `?digest=` and two-step `Location` uploads) and publishes the OCI image manifest.
  - `head_manifest`, `fetch_manifest`, `fetch_blob`, `blob_exists?`, `list_tags`, and `ping`.

## Installation

Add `awsm-oci` to your `shard.yml`:

```yaml
dependencies:
  awsm-oci:
    github: awsm-cr/awsm-oci
```

Run `shards install`.

## Usage

### Pulling a WebAssembly Module or Component

```crystal
require "awsm-oci"

client = Awsm::Oci::Client.new
result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")

puts "Digest:     #{result.digest}"
puts "Media Type: #{result.media_type}"
puts "Component?: #{result.component?}"
puts "Size:       #{result.bytes.size} bytes"
```

### Pushing a WebAssembly Component with Authentication

```crystal
require "awsm-oci"

auth = Awsm::Oci::BasicAuth.new(ENV["OCI_USER"], ENV["OCI_TOKEN"])
client = Awsm::Oci::Client.new(auth: auth)

wasm_bytes = File.read("hello.wasm").to_slice
result = client.push(
  "ghcr.io/awsm-cr/hello:v1.0.0",
  wasm_bytes,
  component: true,
  annotations: {"org.opencontainers.image.source" => "https://github.com/awsm-cr/hello"}
)

puts "Pushed manifest: #{result.digest}"
```

### Connecting to a Local Plain-HTTP Registry

```crystal
require "awsm-oci"

client = Awsm::Oci::Client.new(plain_http: true)
tags = client.list_tags("localhost:5000/my/app")
puts "Available tags: #{tags.join(", ")}"
```

## Development & Testing

```bash
crystal spec
crystal spec -Dmt
crystal tool format --check
crystal docs
```

## License

MIT — see [LICENSE](LICENSE).
