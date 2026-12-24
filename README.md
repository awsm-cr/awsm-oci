# awsm-oci

> [!WARNING]
> **Experimental.** It has known **credential leak and digest verification bugs**. Do not use it with real credentials.

[![CI](https://github.com/awsm-cr/awsm-oci/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-oci/actions/workflows/ci.yml)

Pushes and pulls WebAssembly modules and components to and from OCI registries (GitHub, Docker Hub, Quay, Harbor, Zot, `distribution`, ...).

Artifacts use the [CNCF Wasm OCI artifact layout](https://tag-runtime.cncf.io/wgs/wasm/deliverables/wasm-oci-artifact/): one `application/wasm` layer and an `application/vnd.wasm.config.v0+json` config. They are interchangeable with those of `wkg`. The protocol is the [OCI distribution specification 1.1](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md), except that deleting content, mounting blobs across repositories and resuming interrupted transfers are not implemented.

## Installation

```yaml
dependencies:
  awsm-oci:
    github: awsm-cr/awsm-oci
```

## Usage

```crystal
require "awsm-oci"

client = Awsm::Oci::Client.new

result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
result.bytes      # the binary
result.component? # component or core module
result.reference  # pinned to the digest: ghcr.io/awsm-cr/hello:v1.0.0@sha256:...
```

```crystal
credentials = Awsm::Oci::StaticCredentials.new({
  "ghcr.io" => Awsm::Oci::BasicCredential.new(ENV["OCI_USER"], ENV["OCI_TOKEN"]),
})
client = Awsm::Oci::Client.new(credentials: credentials)

client.push("ghcr.io/awsm-cr/hello:v1.0.0", File.read("hello.wasm").to_slice,
  annotations: {"org.opencontainers.image.source" => "https://github.com/awsm-cr/hello"})
```

`Awsm::Oci::DockerConfig.load` reads what `docker login` stored instead. Credential helpers are not run; if one holds the secret, `CredentialsError` is raised.

Registries are contacted over TLS unless listed:

```crystal
client = Awsm::Oci::Client.new(plain_http: ["localhost:5000"])
client.tags("localhost:5000/my/app")
```

Signatures, SBOMs and other artifacts referring to a manifest are pushed with `subject:` and listed with `Client#referrers`, which also works on registries without the referrers API. Multi-platform indexes resolve to their `wasip2` entry, then `wasip1`, unless `systems:` says otherwise.

## Security

The registry is not trusted:

- Manifests pinned by digest, index entries and blobs are verified against their SHA-256 or SHA-512 digest and size. Other algorithms are rejected.
- Credentials belong to one registry. They are sent only to its scheme, host and port, and to the token server it names itself. Redirects, upload locations and pagination links elsewhere never receive them.
- HTTPS is never abandoned for plain HTTP.
- Sizes, page and redirect counts, idle time and total time are bounded, see `Limits` and `Timeouts`.

A tag can still move, and whoever controls the registry decides what it points to. Pin digests to rule that out.

## Development

```bash
crystal spec
crystal spec -Dmt
REGISTRY=localhost:5000 crystal spec integration   # needs a disposable registry
```

## License

MIT — see [LICENSE](LICENSE).
