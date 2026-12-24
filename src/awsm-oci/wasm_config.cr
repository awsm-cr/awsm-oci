module Awsm::Oci
  # Interface summary of a component, stored in its `WasmConfig`.
  struct ComponentSummary
    include JSON::Serializable

    # Names of the component's exports.
    getter exports : Array(String)

    # Names of the component's imports.
    getter imports : Array(String)

    # WIT world the component targets, if known.
    getter target : String?

    def initialize(@exports : Array(String), @imports : Array(String), @target : String? = nil)
    end
  end

  # Config blob of a WebAssembly artifact (`MediaType::WASM_CONFIG`).
  struct WasmConfig
    include JSON::Serializable

    # RFC 3339 creation time.
    getter created : String?

    # Author of the artifact.
    getter author : String?

    # Always `wasm`.
    getter architecture : String

    # `wasip1` for core modules, `wasip2` for components.
    getter os : String

    # Digests of the layers, in manifest order.
    @[JSON::Field(key: "layerDigests")]
    getter layer_digests : Array(ContentDigest)

    # Present if and only if the artifact is a component.
    getter component : ComponentSummary?

    def initialize(
      @layer_digests : Array(ContentDigest),
      @component : ComponentSummary? = nil,
      @created : String? = nil,
      @author : String? = nil,
    )
      @architecture = "wasm"
      @os = @component ? "wasip2" : "wasip1"
    end
  end
end
