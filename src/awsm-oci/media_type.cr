module Awsm::Oci
  # Media types used by WebAssembly artifacts.
  module MediaType
    # OCI image manifest.
    OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"

    # OCI image index (multi-platform manifest list).
    OCI_INDEX = "application/vnd.oci.image.index.v1+json"

    # Docker schema 2 manifest, structurally identical to `OCI_MANIFEST`.
    DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"

    # Docker manifest list, structurally identical to `OCI_INDEX`.
    DOCKER_MANIFEST_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"

    # Config of the CNCF Wasm OCI artifact layout. Despite the name, `v0` is
    # the first and current version.
    WASM_CONFIG = "application/vnd.wasm.config.v0+json"

    # The only layer type of the CNCF layout, for modules and components alike.
    WASM_LAYER = "application/wasm"

    # Layer type written by `wasm-to-oci` and other tools predating the CNCF
    # layout. Accepted when pulling, never pushed.
    LEGACY_WASM_LAYER = "application/vnd.wasm.content.layer.v1+wasm"

    # Whether *media_type* is a single-artifact manifest.
    def self.manifest?(media_type : String) : Bool
      media_type.in?(OCI_MANIFEST, DOCKER_MANIFEST)
    end

    # Whether *media_type* is a list of manifests.
    def self.index?(media_type : String) : Bool
      media_type.in?(OCI_INDEX, DOCKER_MANIFEST_LIST)
    end

    # Whether *media_type* is a WebAssembly layer.
    def self.wasm_layer?(media_type : String) : Bool
      media_type.in?(WASM_LAYER, LEGACY_WASM_LAYER)
    end
  end
end
