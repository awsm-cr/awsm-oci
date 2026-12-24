module Awsm::Oci
  # OCI Content Descriptor referencing a blob or manifest by media type,
  # cryptographic digest, and byte length.
  #
  # ```
  # desc = Awsm::Oci::Descriptor.new(
  #   media_type: Awsm::Oci::MediaType::WASM_MODULE_LAYER,
  #   digest: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  #   size: 0_i64,
  # )
  # desc.to_json
  # ```
  struct Descriptor
    include JSON::Serializable

    # Media type of the referenced content.
    @[JSON::Field(key: "mediaType")]
    getter media_type : String

    # Cryptographic digest of the referenced content (e.g. `"sha256:..."`).
    getter digest : String

    # Size in bytes of the referenced content.
    getter size : Int64

    # Optional arbitrary key-value annotations attached to the descriptor.
    @[JSON::Field(emit_null: false)]
    getter annotations : Hash(String, String)?

    # Optional list of external URLs from which the content may be downloaded.
    @[JSON::Field(emit_null: false)]
    getter urls : Array(String)?

    # Creates a new `Descriptor`.
    #
    # ```
    # desc = Awsm::Oci::Descriptor.new(
    #   media_type: Awsm::Oci::MediaType::OCI_EMPTY_CONFIG,
    #   digest: Awsm::Oci.sha256_digest("{}".to_slice),
    #   size: 2_i64,
    # )
    # ```
    def initialize(
      @media_type : String,
      @digest : String,
      @size : Int64,
      @annotations : Hash(String, String)? = nil,
      @urls : Array(String)? = nil,
    )
    end
  end

  # OCI Image Manifest (schema version 2) describing a WebAssembly artifact's
  # config descriptor, layer descriptors, and optional annotations.
  #
  # ```
  # manifest = Awsm::Oci::Manifest.from_json(json_string)
  # if layer = manifest.wasm_layer
  #   puts "Wasm layer: #{layer.media_type} (#{layer.size} bytes)"
  # end
  # ```
  struct Manifest
    include JSON::Serializable

    # OCI manifest schema version (always `2` for OCI Image Spec v1).
    @[JSON::Field(key: "schemaVersion")]
    getter schema_version : Int32 = 2

    # Optional manifest media type (typically `MediaType::OCI_MANIFEST`).
    @[JSON::Field(key: "mediaType", emit_null: false)]
    getter media_type : String?

    # Optional OCI 1.1 artifact type identifying the artifact kind.
    @[JSON::Field(key: "artifactType", emit_null: false)]
    getter artifact_type : String?

    # Descriptor for the image/artifact configuration blob.
    getter config : Descriptor

    # Ordered list of layer descriptors comprising the artifact.
    getter layers : Array(Descriptor)

    # Optional key-value annotations attached to the manifest.
    @[JSON::Field(emit_null: false)]
    getter annotations : Hash(String, String)?

    # Creates a new `Manifest`.
    #
    # ```
    # manifest = Awsm::Oci::Manifest.new(
    #   config: config_descriptor,
    #   layers: [layer_descriptor],
    #   media_type: Awsm::Oci::MediaType::OCI_MANIFEST,
    # )
    # ```
    def initialize(
      @config : Descriptor,
      @layers : Array(Descriptor),
      @schema_version : Int32 = 2,
      @media_type : String? = MediaType::OCI_MANIFEST,
      @artifact_type : String? = nil,
      @annotations : Hash(String, String)? = nil,
    )
    end

    # Returns the first layer descriptor whose media type identifies a
    # WebAssembly component or core module, or `nil` if none is present.
    #
    # ```
    # layer = manifest.wasm_layer
    # ```
    def wasm_layer : Descriptor?
      @layers.find { |layer| MediaType.wasm_layer?(layer.media_type) }
    end

    # Returns `true` if the manifest's WebAssembly layer is a WebAssembly
    # Component Model artifact (`MediaType::WASM_COMPONENT_LAYER`).
    #
    # ```
    # manifest.component? # => true
    # ```
    def component? : Bool
      if layer = wasm_layer
        MediaType.wasm_component?(layer.media_type)
      else
        false
      end
    end
  end

  # Optional Component Model metadata embedded inside a `WasmConfig` object.
  #
  # ```
  # meta = Awsm::Oci::WasmComponentMetadata.new(
  #   exports: ["wasi:http/incoming-handler@0.2.0"],
  #   imports: ["wasi:io/streams@0.2.0"],
  #   target: "wasi:http/proxy@0.2.0",
  # )
  # ```
  struct WasmComponentMetadata
    include JSON::Serializable

    # Exported WIT interfaces or world items.
    @[JSON::Field(emit_null: false)]
    getter exports : Array(String)?

    # Imported WIT interfaces or world items.
    @[JSON::Field(emit_null: false)]
    getter imports : Array(String)?

    # Optional target WIT world identifier.
    @[JSON::Field(emit_null: false)]
    getter target : String?

    # Creates a new `WasmComponentMetadata`.
    #
    # ```
    # meta = Awsm::Oci::WasmComponentMetadata.new(target: "wasi:cli/command@0.2.0")
    # ```
    def initialize(
      @exports : Array(String)? = nil,
      @imports : Array(String)? = nil,
      @target : String? = nil,
    )
    end
  end

  # CNCF WebAssembly OCI configuration object (`application/vnd.wasm.config.v1+json`).
  #
  # ```
  # config = Awsm::Oci::WasmConfig.new(
  #   layer_digests: ["sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  #   os: "wasip2",
  #   component: Awsm::Oci::WasmComponentMetadata.new,
  # )
  # config.to_json
  # ```
  struct WasmConfig
    include JSON::Serializable

    # Target CPU/VM architecture (always `"wasm"` for WebAssembly artifacts).
    getter architecture : String = "wasm"

    # Target operating system / WASI profile (`"wasip1"` for core modules, `"wasip2"` for components).
    getter os : String = "wasip1"

    # Ordered list of layer content digests referenced by this configuration.
    @[JSON::Field(key: "layerDigests")]
    getter layer_digests : Array(String) = [] of String

    # Optional Component Model metadata (present for Wasm components).
    @[JSON::Field(emit_null: false)]
    getter component : WasmComponentMetadata?

    # Optional RFC 3339 creation timestamp.
    @[JSON::Field(emit_null: false)]
    getter created : String?

    # Optional author metadata string.
    @[JSON::Field(emit_null: false)]
    getter author : String?

    # Creates a new `WasmConfig`.
    #
    # ```
    # config = Awsm::Oci::WasmConfig.new(
    #   layer_digests: [layer_digest],
    #   os: "wasip1",
    # )
    # ```
    def initialize(
      @layer_digests : Array(String) = [] of String,
      @architecture : String = "wasm",
      @os : String = "wasip1",
      @component : WasmComponentMetadata? = nil,
      @created : String? = nil,
      @author : String? = nil,
    )
    end
  end

  # Response payload for the OCI Distribution Spec `GET /v2/<name>/tags/list` endpoint.
  #
  # ```
  # list = Awsm::Oci::TagsList.from_json(%({"name":"awsm-cr/hello","tags":["v1.0.0","latest"]}))
  # list.tags # => ["v1.0.0", "latest"]
  # ```
  struct TagsList
    include JSON::Serializable

    # Repository name returned by the registry.
    getter name : String

    # List of tags in the repository (`nil` when the repository has no tags).
    getter tags : Array(String)?

    # Creates a new `TagsList`.
    #
    # ```
    # list = Awsm::Oci::TagsList.new("awsm-cr/hello", ["v1.0.0"])
    # ```
    def initialize(@name : String, @tags : Array(String)? = nil)
    end
  end
end
