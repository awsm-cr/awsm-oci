module Awsm::Oci
  # Credentials stored by `docker login` or `podman login`.
  #
  # Only secrets stored in the file itself are used. External credential
  # helpers are never executed; asking for a registry whose secret is held by
  # one raises `CredentialsError` instead of silently going anonymous.
  class DockerConfig < Credentials
    # Largest configuration file accepted, in bytes.
    MAX_SIZE = 1024 * 1024

    # :nodoc:
    struct Entry
      include JSON::Serializable
      getter auth : String?
      getter username : String?
      getter password : String?
      getter identitytoken : String?
      getter registrytoken : String?
    end

    # :nodoc:
    struct Document
      include JSON::Serializable
      getter auths : Hash(String, Entry)?
      @[JSON::Field(key: "credHelpers")]
      getter cred_helpers : Hash(String, String)?
      @[JSON::Field(key: "credsStore")]
      getter creds_store : String?
    end

    # Keyed by registry, optionally followed by a repository prefix.
    @entries = {} of String => Entry
    @helpers = {} of String => String
    @store : String?

    # Parses the contents of a configuration file.
    # Raises `CredentialsError` if they are malformed.
    def initialize(json : String)
      document = Document.from_json(json)
      document.auths.try &.each { |key, entry| @entries[DockerConfig.normalize(key)] = entry }
      document.cred_helpers.try &.each { |key, helper| @helpers[DockerConfig.normalize(key)] = helper }
      @store = document.creds_store.presence
    rescue ex : JSON::ParseException
      # The parser's message can quote the document, which holds secrets.
      raise CredentialsError.new("Malformed Docker configuration at line #{ex.line_number}")
    end

    # Loads *path*, by default `$DOCKER_CONFIG/config.json` or
    # `~/.docker/config.json`. A missing default file means anonymous access;
    # any other problem raises `CredentialsError`.
    def self.load(path : String? = nil) : DockerConfig
      file = path || File.join(ENV["DOCKER_CONFIG"]?.presence || Path.home.join(".docker").to_s, "config.json")
      return new("{}") if path.nil? && !File.exists?(file)
      File.open(file) do |io|
        contents = IO::Memory.new
        if IO.copy(io, contents, MAX_SIZE + 1) > MAX_SIZE
          raise CredentialsError.new("Docker configuration is larger than #{MAX_SIZE} bytes")
        end
        new(contents.to_s)
      end
    rescue ex : IO::Error
      raise CredentialsError.new("Cannot read Docker configuration: #{ex.message}", cause: ex)
    end

    def find(registry : String, repository : String) : Credential?
      key = repository.empty? ? registry : "#{registry}/#{repository}"
      loop do
        if helper = @helpers[key]?
          raise helper_error(registry, helper)
        end
        if entry = @entries[key]?
          credential = credential(entry, registry)
          return credential if credential
          # `docker login` leaves an empty entry behind when it hands the
          # secret to the store.
          @store.try { |store| raise helper_error(registry, store) }
        end
        slash = key.rindex('/') || return
        key = key[0...slash]
      end
    end

    # :nodoc:
    #
    # Reduces the key forms found in the wild (`https://index.docker.io/v1/`,
    # `ghcr.io`, `quay.io/team`) to `registry[/repository prefix]`.
    def self.normalize(key : String) : String
      host, _, path = key.lchop("https://").lchop("http://").rstrip('/').partition('/')
      host = host.downcase
      host = Reference::DOCKER_HUB if host.in?("docker.io", "index.docker.io")
      path.in?("", "v1", "v2") ? host : "#{host}/#{path}"
    end

    private def credential(entry : Entry, registry : String) : Credential?
      if token = entry.identitytoken.presence
        return RefreshToken.new(token)
      end
      if token = entry.registrytoken.presence
        return BearerToken.new(token)
      end
      if auth = entry.auth.presence
        username, colon, password = Base64.decode_string(auth).partition(':')
        raise CredentialsError.new("Malformed Docker credentials for #{registry}") if colon.empty?
        # Written by some versions of Docker on Windows.
        return BasicCredential.new(username, password.rstrip('\0'))
      end
      if (username = entry.username.presence) && (password = entry.password)
        BasicCredential.new(username, password)
      end
    rescue ex : Base64::Error
      raise CredentialsError.new("Malformed Docker credentials for #{registry}", cause: ex)
    end

    private def helper_error(registry : String, helper : String) : CredentialsError
      CredentialsError.new("Credentials for #{registry} are held by the Docker credential helper #{helper.inspect}, which is not supported; pass them as StaticCredentials")
    end
  end
end
