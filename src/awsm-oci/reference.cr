module Awsm::Oci
  # Parsed representation of an OCI image reference.
  #
  # Supports full registry-qualified references, custom ports, tags, content
  # digests, implicit `:latest` tags, and optional Docker Hub normalization.
  #
  # ```
  # ref = Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1.0.0")
  # ref.registry   # => "ghcr.io"
  # ref.repository # => "awsm-cr/hello"
  # ref.tag        # => "v1.0.0"
  # ref.digest     # => nil
  # ref.reference  # => "v1.0.0"
  # ```
  struct Reference
    # Default registry hostname used when an image reference omits one.
    DEFAULT_REGISTRY = "registry-1.docker.io"

    # Default tag applied when neither a tag nor a digest is specified.
    DEFAULT_TAG = "latest"

    # :nodoc:
    private REGISTRY_REGEX = /\A[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?(:[0-9]{1,5})?\z/

    # :nodoc:
    private REPO_REGEX = /\A[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*)*\z/

    # :nodoc:
    private TAG_REGEX = /\A[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}\z/

    # :nodoc:
    private DIGEST_REGEX = /\A([a-z0-9]+(?:[+._-][a-z0-9]+)*):([a-fA-F0-9]{32,})\z/

    # Registry host (and optional `:port`), e.g. `"ghcr.io"` or `"localhost:5000"`.
    getter registry : String

    # Repository path on the registry, e.g. `"awsm-cr/hello"` or `"library/alpine"`.
    getter repository : String

    # Optional image tag, e.g. `"v1.0.0"` or `"latest"`.
    # `nil` when the reference was specified strictly by digest.
    getter tag : String?

    # Optional content digest, e.g. `"sha256:e3b0c442..."`.
    getter digest : String?

    # Creates a new validated `Reference` from its individual components.
    #
    # Raises `InvalidReferenceError` if any component fails OCI syntax rules.
    #
    # ```
    # ref = Awsm::Oci::Reference.new("ghcr.io", "awsm-cr/hello", tag: "v1.0.0")
    # ref.to_s # => "ghcr.io/awsm-cr/hello:v1.0.0"
    # ```
    def initialize(
      @registry : String,
      @repository : String,
      @tag : String? = nil,
      @digest : String? = nil,
    )
      @tag = DEFAULT_TAG if @tag.nil? && @digest.nil?
      validate!
    end

    # Parses an OCI image reference string into a `Reference`.
    #
    # When *raw* omits a registry hostname, *default_registry* is used
    # (defaults to `DEFAULT_REGISTRY`, `"registry-1.docker.io"`).
    #
    # When *normalize_docker_hub* is `true` (the default), `"docker.io"` and
    # `"index.docker.io"` are normalized to `"registry-1.docker.io"`, and
    # single-segment Docker Hub repositories (e.g. `"hello"`) are normalized
    # to `"library/hello"`.
    #
    # Raises `InvalidReferenceError` on malformed inputs.
    #
    # ```
    # ref = Awsm::Oci::Reference.parse("localhost:5000/my/app")
    # ref.registry   # => "localhost:5000"
    # ref.repository # => "my/app"
    # ref.tag        # => "latest"
    #
    # hub = Awsm::Oci::Reference.parse("alpine:3.20")
    # hub.registry   # => "registry-1.docker.io"
    # hub.repository # => "library/alpine"
    # ```
    def self.parse(
      raw : String,
      default_registry : String = DEFAULT_REGISTRY,
      normalize_docker_hub : Bool = true,
    ) : Reference
      if raw.empty? || raw.includes?(" ") || raw.includes?("\t") || raw.includes?("\n") || raw.includes?("\r")
        raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: must be non-empty without whitespace")
      end

      if raw.includes?("://")
        raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: must not include a URL scheme")
      end

      rest = raw
      digest : String? = nil
      tag : String? = nil

      # Split off @digest if present
      if at_idx = rest.index('@')
        digest = rest[(at_idx + 1)..]
        rest = rest[0...at_idx]
        if digest.empty?
          raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: empty digest")
        end
      end

      # Split off :tag if present (only after the last '/' so registry ports are preserved)
      last_slash = rest.rindex('/')
      colon_search_start = last_slash ? last_slash + 1 : 0
      if colon_idx = rest.index(':', colon_search_start)
        tag = rest[(colon_idx + 1)..]
        rest = rest[0...colon_idx]
        if tag.empty?
          raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: empty tag")
        end
      end

      if rest.empty?
        raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: missing repository name")
      end

      registry, repository = split_registry_and_repository(rest, default_registry, normalize_docker_hub)

      if repository.empty?
        raise InvalidReferenceError.new("Invalid OCI reference #{raw.inspect}: missing repository name")
      end

      new(registry, repository, tag: tag, digest: digest)
    end

    # Returns the manifest reference identifier to use in OCI API paths:
    # the `digest` if present, otherwise the `tag` (or `"latest"`).
    #
    # ```
    # Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1").reference # => "v1"
    # ```
    def reference : String
      @digest || @tag || DEFAULT_TAG
    end

    # Formats the reference back into canonical OCI string form.
    #
    # ```
    # Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1.0.0").to_s
    # # => "ghcr.io/awsm-cr/hello:v1.0.0"
    # ```
    def to_s(io : IO) : Nil
      io << @registry << '/' << @repository
      if t = @tag
        io << ':' << t
      end
      if d = @digest
        io << '@' << d
      end
    end

    private def self.split_registry_and_repository(
      name : String,
      default_registry : String,
      normalize_docker_hub : Bool,
    ) : {String, String}
      if slash_idx = name.index('/')
        first = name[0...slash_idx]
        remainder = name[(slash_idx + 1)..]
        if looks_like_registry?(first)
          registry = first
          repository = remainder
        else
          registry = default_registry
          repository = name
        end
      else
        registry = default_registry
        repository = name
      end

      if normalize_docker_hub
        if registry == "docker.io" || registry == "index.docker.io"
          registry = DEFAULT_REGISTRY
        end
        if registry == DEFAULT_REGISTRY && !repository.includes?('/')
          repository = "library/#{repository}"
        end
      end

      {registry, repository}
    end

    private def self.looks_like_registry?(segment : String) : Bool
      segment == "localhost" || segment.includes?('.') || segment.includes?(':')
    end

    private def validate! : Nil
      unless @registry.matches?(REGISTRY_REGEX)
        raise InvalidReferenceError.new("Invalid registry host: #{@registry.inspect}")
      end

      if colon_idx = @registry.rindex(':')
        port_str = @registry[(colon_idx + 1)..]
        port = port_str.to_i?
        if port.nil? || port <= 0 || port > 65535
          raise InvalidReferenceError.new("Invalid registry port in #{@registry.inspect}")
        end
      end

      unless @repository.matches?(REPO_REGEX)
        raise InvalidReferenceError.new("Invalid OCI repository name: #{@repository.inspect}")
      end

      if t = @tag
        unless t.matches?(TAG_REGEX)
          raise InvalidReferenceError.new("Invalid OCI tag: #{t.inspect}")
        end
      end

      if d = @digest
        match = d.match(DIGEST_REGEX)
        unless match
          raise InvalidReferenceError.new("Invalid OCI digest: #{d.inspect}")
        end
        algo = match[1]
        hex = match[2]
        if algo == "sha256" && hex.size != 64
          raise InvalidReferenceError.new("Invalid sha256 digest length in #{d.inspect}: expected 64 hex characters")
        end
      end
    end
  end
end
