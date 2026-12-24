module Awsm::Oci
  # Platform an index entry is built for.
  struct Platform
    include JSON::Serializable

    # `wasm` for WebAssembly artifacts.
    getter architecture : String

    # `wasip1` for modules, `wasip2` for components.
    getter os : String

    def initialize(@architecture : String, @os : String)
    end
  end

  # Reference to content by media type, digest and size.
  struct Descriptor
    include JSON::Serializable

    # Media type of the content.
    @[JSON::Field(key: "mediaType")]
    getter media_type : String

    # Digest of the content.
    getter digest : ContentDigest

    # Size of the content in bytes.
    getter size : Int64

    # Type of the artifact, when the descriptor points to a manifest.
    @[JSON::Field(key: "artifactType")]
    getter artifact_type : String?

    # Platform, when the descriptor is an index entry.
    getter platform : Platform?

    # Free-form metadata.
    getter annotations : Hash(String, String)?

    def initialize(
      @media_type : String,
      @digest : ContentDigest,
      @size : Int64,
      @artifact_type : String? = nil,
      @platform : Platform? = nil,
      @annotations : Hash(String, String)? = nil,
    )
    end

    # Describes *bytes*, hashed with SHA-256.
    def self.of(bytes : Bytes, media_type : String) : Descriptor
      new(media_type, ContentDigest.of(bytes), bytes.size.to_i64)
    end
  end

  # Image manifest: one artifact, made of a config and layers.
  struct Manifest
    include JSON::Serializable

    @[JSON::Field(key: "schemaVersion")]
    getter schema_version : Int32

    # Media type of the manifest itself.
    @[JSON::Field(key: "mediaType")]
    getter media_type : String?

    # Type of the artifact. Unset for Wasm artifacts, whose config media type
    # identifies them.
    @[JSON::Field(key: "artifactType")]
    getter artifact_type : String?

    # Config blob.
    getter config : Descriptor

    # Content blobs.
    getter layers : Array(Descriptor)

    # Manifest this one refers to, for signatures, SBOMs and the like.
    getter subject : Descriptor?

    # Free-form metadata.
    getter annotations : Hash(String, String)?

    def initialize(
      @config : Descriptor,
      @layers : Array(Descriptor),
      @media_type : String? = MediaType::OCI_MANIFEST,
      @artifact_type : String? = nil,
      @subject : Descriptor? = nil,
      @annotations : Hash(String, String)? = nil,
    )
      @schema_version = 2
    end

    # Returns the WebAssembly layer. Raises `UnsupportedArtifactError` unless
    # there is exactly one layer and it is WebAssembly, as the CNCF layout
    # requires consumers to do.
    def wasm_layer : Descriptor
      layer = layers.first?
      if layer.nil? || layers.size > 1 || !MediaType.wasm_layer?(layer.media_type)
        found = layers.first(8).map(&.media_type.[0, 100].inspect).join(", ")
        raise UnsupportedArtifactError.new("Expected exactly one #{MediaType::WASM_LAYER} layer, found #{layers.size}: [#{found}]")
      end
      layer
    end
  end

  # Image index: a list of manifests, for instance one per platform.
  struct Index
    include JSON::Serializable

    @[JSON::Field(key: "schemaVersion")]
    getter schema_version : Int32

    # Media type of the index itself.
    @[JSON::Field(key: "mediaType")]
    getter media_type : String?

    # Listed manifests.
    getter manifests : Array(Descriptor)

    # Free-form metadata.
    getter annotations : Hash(String, String)?

    def initialize(
      @manifests : Array(Descriptor),
      @media_type : String? = MediaType::OCI_INDEX,
      @annotations : Hash(String, String)? = nil,
    )
      @schema_version = 2
    end

    # Selects the WebAssembly entry for the first of *systems* that is listed.
    # Returns `nil` if there is none.
    def select_wasm(systems : Enumerable(String)) : Descriptor?
      systems.each do |os|
        entry = manifests.find do |candidate|
          candidate.platform.try { |platform| platform.architecture == "wasm" && platform.os == os }
        end
        return entry if entry
      end
      nil
    end
  end

  # A manifest or index exactly as the registry stores it, with the descriptor
  # that identifies it. Its digest has been verified or computed locally.
  struct ManifestDocument
    # Digest, size and media type of `#bytes`.
    getter descriptor : Descriptor

    # Serialized form, as hashed.
    getter bytes : Bytes

    # Parsed form.
    getter content : Manifest | Index

    private def initialize(@descriptor : Descriptor, @bytes : Bytes, @content : Manifest | Index)
    end

    # The content as a manifest. Raises `UnsupportedArtifactError` if it is an
    # index.
    def manifest : Manifest
      content.as?(Manifest) || raise UnsupportedArtifactError.new("#{descriptor.digest} is an index, not a manifest")
    end

    # The content as an index. Raises `UnsupportedArtifactError` if it is a
    # manifest.
    def index : Index
      content.as?(Index) || raise UnsupportedArtifactError.new("#{descriptor.digest} is a manifest, not an index")
    end

    # Fields that tell manifests and indexes apart.
    private struct Shape
      include JSON::Serializable
      @[JSON::Field(key: "schemaVersion")]
      getter schema_version : Int32
      @[JSON::Field(key: "mediaType")]
      getter media_type : String?
      getter layers : Array(JSON::Any)?
      getter config : JSON::Any?
      getter manifests : Array(JSON::Any)?
    end

    # Parses *bytes*, which the registry labelled *content_type*.
    #
    # Raises `UnsupportedArtifactError` if the label and the content disagree
    # or the content could be read both as a manifest and as an index: two
    # clients must never see different artifacts behind one digest.
    def self.parse(bytes : Bytes, content_type : String?, digest : ContentDigest) : ManifestDocument
      json = String.new(bytes)
      raise UnsupportedArtifactError.new("Manifest is not valid UTF-8") unless json.valid_encoding?
      shape = Shape.from_json(json)
      media_type = shape.media_type || content_type || raise UnsupportedArtifactError.new("Manifest has no media type")
      if content_type && content_type != media_type
        raise UnsupportedArtifactError.new("Manifest is served as #{content_type.inspect} but declares #{media_type.inspect}")
      end
      unless shape.schema_version == 2
        raise UnsupportedArtifactError.new("Unsupported manifest schema version #{shape.schema_version}")
      end

      if MediaType.manifest?(media_type) && shape.manifests.nil?
        content = Manifest.from_json(json)
      elsif MediaType.index?(media_type) && shape.layers.nil? && shape.config.nil?
        content = Index.from_json(json)
      else
        raise UnsupportedArtifactError.new("Unsupported or ambiguous manifest of type #{media_type[0, 100].inspect}")
      end
      new(Descriptor.new(media_type, digest, bytes.size.to_i64), bytes, content)
    rescue ex : JSON::ParseException
      raise UnsupportedArtifactError.new("Malformed manifest: #{ex.message}", cause: ex)
    end
  end
end
