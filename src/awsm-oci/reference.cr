module Awsm::Oci
  # A validated image reference: `registry[:port]/repository[:tag][@digest]`.
  #
  # ```
  # ref = Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1.0.0")
  # ref.registry   # => "ghcr.io"
  # ref.repository # => "awsm-cr/hello"
  # ref.tag        # => "v1.0.0"
  # ```
  struct Reference
    # API host of Docker Hub, used when a reference names no registry.
    DOCKER_HUB = "registry-1.docker.io"

    # Tag used when a reference has neither tag nor digest.
    DEFAULT_TAG = "latest"

    # Longest accepted `registry/repository`, matching other clients.
    MAX_NAME_SIZE = 255

    private DOCKER_HUB_ALIASES = {"docker.io", "index.docker.io", DOCKER_HUB}

    private REGISTRY   = /\A(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*|\[[0-9a-f:.]+\])(?::([0-9]{1,5}))?\z/
    private REPOSITORY = /\A[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*\z/
    private TAG        = /\A[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}\z/

    # Registry host with optional port, lowercase.
    getter registry : String

    # Repository path, such as `awsm-cr/hello`.
    getter repository : String

    # Tag, `nil` if the reference has only a digest.
    getter tag : String?

    # Digest the reference is pinned to, if any.
    getter digest : ContentDigest?

    # Builds a reference from its parts. Docker Hub aliases are normalized to
    # `DOCKER_HUB`, and `latest` is used if both *tag* and *digest* are `nil`.
    # Raises `InvalidReferenceError` if a part is malformed.
    def initialize(registry : String, @repository : String, @tag : String? = nil, @digest : ContentDigest? = nil)
      @registry = Reference.normalize_registry(registry)
      @tag = DEFAULT_TAG if @tag.nil? && @digest.nil?

      if @registry.bytesize + 1 + @repository.bytesize > MAX_NAME_SIZE
        raise InvalidReferenceError.new("Repository name is longer than #{MAX_NAME_SIZE} bytes")
      end
      unless @repository.matches?(REPOSITORY)
        raise InvalidReferenceError.new("Invalid repository name #{@repository.inspect}")
      end
      if (tag = @tag) && !Reference.valid_tag?(tag)
        raise InvalidReferenceError.new("Invalid tag #{tag[0, 160].inspect}")
      end
    end

    # Parses a reference. As in Docker, a first path segment that contains
    # neither `.` nor `:` and is not `localhost` belongs to the repository on
    # Docker Hub, and single-segment Docker Hub names live under `library/`.
    #
    # Raises `InvalidReferenceError` or `InvalidDigestError`.
    def self.parse(raw : String) : Reference
      if raw.bytesize > 2 * MAX_NAME_SIZE || !raw.valid_encoding?
        raise InvalidReferenceError.new("Image reference is too long or not valid UTF-8")
      end

      name, at, digest = raw.partition('@')
      last_segment = (name.rindex('/') || -1) + 1
      tag = nil
      if colon = name.index(':', last_segment)
        tag = name[(colon + 1)..]
        name = name[0...colon]
      end

      registry, repository = split_name(name)
      new(registry, repository, tag, at.empty? ? nil : ContentDigest.parse(digest))
    end

    # Returns the same repository addressed by *digest*.
    def with_digest(digest : ContentDigest) : Reference
      Reference.new(registry, repository, tag, digest)
    end

    # The identifier used in manifest requests: the digest if pinned,
    # otherwise the tag.
    def identifier : String
      digest.try(&.to_s) || tag || DEFAULT_TAG
    end

    def to_s(io : IO) : Nil
      io << registry << '/' << repository
      tag.try { |value| io << ':' << value }
      digest.try { |value| io << '@' << value }
    end

    # Whether *tag* is a well-formed tag.
    def self.valid_tag?(tag : String) : Bool
      tag.ascii_only? && tag.matches?(TAG)
    end

    # :nodoc:
    #
    # Validates a registry host and brings it into canonical form.
    def self.normalize_registry(registry : String) : String
      host = registry.downcase
      match = REGISTRY.match(host) if host.bytesize <= MAX_NAME_SIZE && host.ascii_only?
      raise InvalidReferenceError.new("Invalid registry #{registry[0, 160].inspect}") unless match
      if port = match[1]?
        raise InvalidReferenceError.new("Invalid registry port in #{registry.inspect}") unless 1 <= port.to_i <= 65535
      end
      DOCKER_HUB_ALIASES.includes?(host) ? DOCKER_HUB : host
    end

    private def self.split_name(name : String) : {String, String}
      first, slash, rest = name.partition('/')
      if !slash.empty? && (first.compare("localhost", case_insensitive: true) == 0 || first.includes?('.') || first.includes?(':'))
        registry, repository = first, rest
      else
        registry, repository = DOCKER_HUB, name
      end
      if DOCKER_HUB_ALIASES.includes?(registry.downcase) && !repository.includes?('/') && !repository.empty?
        repository = "library/#{repository}"
      end
      {registry, repository}
    end
  end
end
