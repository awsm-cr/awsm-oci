module Awsm::Oci
  # Standard OCI and CNCF WebAssembly media type constants and helpers.
  #
  # ```
  # Awsm::Oci::MediaType.wasm_component?(Awsm::Oci::MediaType::WASM_COMPONENT_LAYER) # => true
  # Awsm::Oci::MediaType.wasm_layer?(Awsm::Oci::MediaType::WASM_MODULE_LAYER)        # => true
  # ```
  module MediaType
    # Standard OCI Image Manifest v1 media type.
    OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"

    # Standard OCI Image Index v1 media type.
    OCI_INDEX = "application/vnd.oci.image.index.v1+json"

    # Standard OCI empty config media type (`{}`).
    OCI_EMPTY_CONFIG = "application/vnd.oci.empty.v1+json"

    # Docker Distribution Manifest v2 Schema 2 media type.
    DOCKER_MANIFEST_V2 = "application/vnd.docker.distribution.manifest.v2+json"

    # CNCF WebAssembly OCI config v1 media type.
    WASM_CONFIG = "application/vnd.wasm.config.v1+json"

    # Legacy CNCF WebAssembly OCI config v0 media type for backwards compatibility.
    WASM_CONFIG_V0 = "application/vnd.wasm.config.v0+json"

    # CNCF WebAssembly core module layer media type.
    WASM_MODULE_LAYER = "application/vnd.wasm.content.layer.v1+wasm"

    # CNCF WebAssembly Component Model layer media type.
    WASM_COMPONENT_LAYER = "application/vnd.wasm.component.v1+wasm"

    # Generic WebAssembly media type accepted as a fallback when pulling.
    WASM_GENERIC = "application/wasm"

    # Returns `true` if *media_type* identifies a WebAssembly component layer.
    #
    # ```
    # Awsm::Oci::MediaType.wasm_component?("application/vnd.wasm.component.v1+wasm")     # => true
    # Awsm::Oci::MediaType.wasm_component?("application/vnd.wasm.content.layer.v1+wasm") # => false
    # ```
    def self.wasm_component?(media_type : String) : Bool
      media_type == WASM_COMPONENT_LAYER
    end

    # Returns `true` if *media_type* identifies a core WebAssembly module layer.
    #
    # ```
    # Awsm::Oci::MediaType.wasm_module?("application/vnd.wasm.content.layer.v1+wasm") # => true
    # Awsm::Oci::MediaType.wasm_module?("application/wasm")                           # => true
    # ```
    def self.wasm_module?(media_type : String) : Bool
      media_type == WASM_MODULE_LAYER || media_type == WASM_GENERIC
    end

    # Returns `true` if *media_type* identifies any supported WebAssembly layer
    # (either a core module or a component).
    #
    # ```
    # Awsm::Oci::MediaType.wasm_layer?("application/vnd.wasm.component.v1+wasm") # => true
    # Awsm::Oci::MediaType.wasm_layer?("application/octet-stream")               # => false
    # ```
    def self.wasm_layer?(media_type : String) : Bool
      wasm_component?(media_type) || wasm_module?(media_type)
    end

    # Returns `true` if *media_type* identifies a WebAssembly OCI config blob
    # (v1 or legacy v0).
    #
    # ```
    # Awsm::Oci::MediaType.wasm_config?("application/vnd.wasm.config.v1+json") # => true
    # Awsm::Oci::MediaType.wasm_config?("application/vnd.wasm.config.v0+json") # => true
    # ```
    def self.wasm_config?(media_type : String) : Bool
      media_type == WASM_CONFIG || media_type == WASM_CONFIG_V0
    end
  end
end
