module Awsm::Oci
  # Client for registries implementing the OCI distribution specification 1.1,
  # specialised in WebAssembly artifacts.
  #
  # Registries are not trusted: content is verified against its digest and
  # size, responses are bounded by `Limits` and `Timeouts`, and credentials are
  # only sent to the scheme, host and port they are configured for (and the
  # token server it names).
  #
  # A client can be shared between fibers and threads.
  #
  # ```
  # client = Awsm::Oci::Client.new(credentials: Awsm::Oci::DockerConfig.load)
  # result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
  # File.write("hello.wasm", result.bytes)
  # ```
  class Client
    # Platforms looked for in an index, most preferred first.
    DEFAULT_SYSTEMS = ["wasip2", "wasip1"]

    private MANIFEST_TYPES = {
      MediaType::OCI_MANIFEST, MediaType::OCI_INDEX, MediaType::DOCKER_MANIFEST, MediaType::DOCKER_MANIFEST_LIST,
    }.join(", ")

    private struct TagPage
      include JSON::Serializable
      getter tags : Array(String)?
    end

    @plain_http : Set(String)

    # - *credentials*: `StaticCredentials`, `DockerConfig` or your own source.
    # - *plain_http*: registries (`host[:port]`) to contact without TLS.
    # - *chunk_size*: upload blobs in parts of this many bytes, for registries
    #   or proxies that refuse large requests.
    def initialize(
      credentials : Credentials = StaticCredentials.none,
      plain_http : Enumerable(String) = [] of String,
      tls : OpenSSL::SSL::Context::Client = OpenSSL::SSL::Context::Client.new,
      timeouts : Timeouts = Timeouts.new,
      @limits : Limits = Limits.new,
      chunk_size : Int32? = nil,
      user_agent : String = "awsm-oci/#{VERSION}",
    )
      raise ArgumentError.new("chunk_size must be positive") if chunk_size && chunk_size <= 0
      @plain_http = plain_http.map { |registry| Reference.normalize_registry(registry) }.to_set
      transport = Transport.new(timeouts, tls, user_agent)
      @session = Session.new(transport, Authenticator.new(credentials, transport, @limits), @limits)
      @blobs = BlobUpload.new(@session, chunk_size)
    end

    # Whether *registry* implements the distribution API and accepts the
    # configured credentials.
    def ping(registry : String) : Bool
      host = Reference.normalize_registry(registry)
      target = Target.new(origin(host), host, "", "")
      @session.request(target, "GET", target.endpoint("")) do |response|
        next false if response.status_code == 404
        Body.check!(response, {200})
        true
      end
    end

    # Downloads the WebAssembly binary *ref* points to.
    #
    # If *ref* is a multi-platform index, the entry for the first of *systems*
    # it lists is used. Raises `UnsupportedArtifactError` if there is none or
    # the artifact does not consist of exactly one WebAssembly layer, and
    # `DigestMismatchError` if anything received differs from what was
    # referenced.
    def pull(ref : String | Reference, systems : Enumerable(String) = DEFAULT_SYSTEMS) : PullResult
      reference = parse(ref)
      document = resolve(reference, systems)
      manifest = document.manifest
      bytes = fetch_blob(reference, manifest.wasm_layer)
      binary = WasmBinary.new(bytes)
      PullResult.new(reference.with_digest(document.descriptor.digest), bytes, binary.component?, manifest)
    end

    # Uploads a WebAssembly module or component in the CNCF artifact layout.
    #
    # The kind of artifact and the interface recorded in its config are read
    # from *wasm*. Unless *created* is given, pushing the same binary twice
    # produces the same digest. If *ref* has a digest the manifest must match
    # it, otherwise `DigestMismatchError` is raised before anything is sent.
    #
    # - *world*: WIT world the component targets.
    # - *subject*: manifest this artifact refers to.
    def push(
      ref : String | Reference,
      wasm : Bytes,
      *,
      annotations : Hash(String, String)? = nil,
      world : String? = nil,
      author : String? = nil,
      created : Time? = nil,
      subject : Descriptor? = nil,
    ) : PushResult
      reference = parse(ref)
      binary = WasmBinary.new(wasm)
      layer = Descriptor.of(wasm, MediaType::WASM_LAYER)
      summary = binary.summary(world) if binary.component?
      config = WasmConfig.new([layer.digest], summary, created.try(&.to_rfc3339), author).to_json.to_slice
      manifest = Manifest.new(
        Descriptor.of(config, MediaType::WASM_CONFIG), [layer],
        subject: subject, annotations: annotations,
      )
      bytes = manifest.to_json.to_slice
      reference.digest.try &.verify!(bytes)

      target = target(reference, push: true)
      @blobs.upload(target, wasm, layer.digest)
      @blobs.upload(target, config, manifest.config.digest)
      subject_handled = put_manifest(reference, bytes, MediaType::OCI_MANIFEST) do |response|
        response.headers.has_key?("OCI-Subject")
      end

      descriptor = Descriptor.of(bytes, MediaType::OCI_MANIFEST)
      if subject && !subject_handled
        entry = Descriptor.new(
          descriptor.media_type, descriptor.digest, descriptor.size,
          artifact_type: MediaType::WASM_CONFIG, annotations: annotations,
        )
        add_tagged_referrer(reference, subject.digest, entry)
      end
      PushResult.new(reference.with_digest(reference.digest || descriptor.digest), descriptor, manifest)
    end

    # Fetches the manifest or index *ref* points to.
    def fetch(ref : String | Reference) : ManifestDocument
      reference = parse(ref)
      target = target(reference)
      headers = HTTP::Headers{"Accept" => MANIFEST_TYPES}
      address = target.repository_endpoint("manifests/#{reference.identifier}")
      @session.request(target, "GET", address, headers) do |response|
        Body.check!(response, {200})
        bytes = Body.read(response, @limits.manifest_size)
        reference.digest.try &.verify!(bytes)
        ManifestDocument.parse(bytes, media_type(response), reference.digest || ContentDigest.of(bytes))
      end
    end

    # Fetches the manifest *ref* points to, choosing among *systems* if it is a
    # multi-platform index.
    def resolve(ref : String | Reference, systems : Enumerable(String) = DEFAULT_SYSTEMS) : ManifestDocument
      reference = parse(ref)
      document = fetch(reference)
      index = document.content
      return document unless index.is_a?(Index)

      entry = index.select_wasm(systems)
      raise UnsupportedArtifactError.new("#{reference} has no WebAssembly artifact for #{systems.join(" or ")}") unless entry
      selected = fetch(reference.with_digest(entry.digest))
      unless selected.descriptor.size == entry.size && selected.descriptor.media_type == entry.media_type
        raise DigestMismatchError.new("#{entry.media_type} of #{entry.size} bytes", "#{selected.descriptor.media_type} of #{selected.descriptor.size} bytes")
      end
      selected.manifest
      selected
    end

    # Looks up a manifest without downloading it. Returns `nil` if it does not
    # exist. For a tag, the digest is the registry's claim; content fetched by
    # it is verified as usual.
    def head(ref : String | Reference) : Descriptor?
      reference = parse(ref)
      target = target(reference)
      headers = HTTP::Headers{"Accept" => MANIFEST_TYPES}
      address = target.repository_endpoint("manifests/#{reference.identifier}")
      descriptor = @session.request(target, "HEAD", address, headers) do |response|
        return if response.status_code == 404
        Body.check!(response, {200})
        digest = reference.digest || response.headers["Docker-Content-Digest"]?.try { |value| ContentDigest.parse(value) }
        size = response.headers["Content-Length"]?.try(&.to_i64?)
        type = media_type(response)
        Descriptor.new(type, digest, size) if digest && size && type
      end
      # These headers are optional, in which case only the content can tell.
      descriptor || fetch(reference).descriptor
    end

    # Whether the repository of *ref* has a blob with *digest*.
    def blob_exists?(ref : String | Reference, digest : ContentDigest) : Bool
      @blobs.exists?(target(parse(ref)), digest)
    end

    # Downloads and verifies the blob described by *descriptor*.
    def fetch_blob(ref : String | Reference, descriptor : Descriptor) : Bytes
      memory = IO::Memory.new
      fetch_blob(ref, descriptor, memory)
      memory.to_slice
    end

    # Downloads the blob described by *descriptor* to *output* without holding
    # it in memory. Content is written before it can be verified: if this
    # raises, whatever reached *output* must be discarded.
    def fetch_blob(ref : String | Reference, descriptor : Descriptor, output : IO) : Nil
      size = descriptor.size
      raise UnsupportedArtifactError.new("Descriptor has a negative size") if size < 0
      if size > @limits.blob_size
        raise LimitExceededError.new("Blob of #{size} bytes is larger than #{@limits.blob_size} bytes")
      end
      target = target(parse(ref))
      hasher = descriptor.digest.algorithm.hasher
      @session.request(target, "GET", target.repository_endpoint("blobs/#{descriptor.digest}")) do |response|
        Body.check!(response, {200})
        received = Body.copy(response, output, size, hasher)
        raise DigestMismatchError.new("#{size} bytes", "#{received} bytes") unless received == size
      end
      descriptor.digest.verify!(hasher)
    end

    # Downloads the Wasm config of *manifest*. Raises `UnsupportedArtifactError`
    # if it has another kind of config or the config describes other layers.
    def fetch_config(ref : String | Reference, manifest : Manifest) : WasmConfig
      unless manifest.config.media_type == MediaType::WASM_CONFIG
        raise UnsupportedArtifactError.new("Config has type #{manifest.config.media_type[0, 100].inspect}")
      end
      if manifest.config.size > @limits.manifest_size
        raise LimitExceededError.new("Config is larger than #{@limits.manifest_size} bytes")
      end
      config = WasmConfig.from_json(String.new(fetch_blob(ref, manifest.config)))
      unless config.layer_digests == manifest.layers.map(&.digest)
        raise UnsupportedArtifactError.new("Config describes other layers than the manifest")
      end
      config
    rescue ex : JSON::ParseException
      raise UnsupportedArtifactError.new("Malformed Wasm config: #{ex.message}", cause: ex)
    end

    # Lists every tag of the repository of *ref*, following pagination.
    # *page_size* suggests how many to transfer per request.
    def tags(ref : String | Reference, page_size : Int32? = nil) : Array(String)
      target = target(parse(ref))
      address = target.repository_endpoint("tags/list")
      address = address.with_query(URI::Params{"n" => page_size.to_s}) if page_size
      tags = [] of String
      each_page(target, address, "application/json") do |bytes|
        page = TagPage.from_json(String.new(bytes)).tags || [] of String
        raise ProtocolError.new("Registry listed a malformed tag") unless page.all? { |tag| Reference.valid_tag?(tag) }
        tags.concat(page)
      end
      tags
    rescue ex : JSON::ParseException
      raise ProtocolError.new("Malformed tag list: #{ex.message}", cause: ex)
    end

    private def parse(ref : String | Reference) : Reference
      ref.is_a?(Reference) ? ref : Reference.parse(ref)
    end

    private def origin(registry : String) : Origin
      scheme = @plain_http.includes?(registry) ? "http" : "https"
      Address.parse("#{scheme}://#{registry}/").origin
    end

    private def target(reference : Reference, push : Bool = false) : Target
      scope = "repository:#{reference.repository}:#{push ? "pull,push" : "pull"}"
      Target.new(origin(reference.registry), reference.registry, reference.repository, scope)
    end

    private def media_type(response : HTTP::Client::Response) : String?
      response.headers["Content-Type"]?.try(&.partition(';')[0].strip.downcase.presence)
    end

    # Stores a manifest and yields the response.
    private def put_manifest(reference : Reference, bytes : Bytes, media_type : String, & : HTTP::Client::Response -> T) : T forall T
      target = target(reference, push: true)
      address = target.repository_endpoint("manifests/#{reference.tag || reference.identifier}")
      headers = HTTP::Headers{"Content-Type" => media_type}
      @session.request(target, "PUT", address, headers, bytes) do |response|
        Body.check!(response, {201})
        response.headers["Docker-Content-Digest"]?.try { |value| ContentDigest.parse(value).verify!(bytes) }
        yield response
      end
    end

    # Yields the body of each page of a listing.
    private def each_page(target : Target, address : Address, accept : String, & : Bytes ->) : Nil
      headers = HTTP::Headers{"Accept" => accept}
      budget = @limits.listing_size
      @limits.pages.times do
        bytes, following = @session.request(target, "GET", address, headers) do |response, final|
          Body.check!(response, {200})
          body = Body.read(response, {@limits.manifest_size, budget}.min)
          {body, Pagination.next_page(response, final)}
        end
        yield bytes
        return unless following
        budget -= bytes.size
        address = following
      end
      raise LimitExceededError.new("Listing has more than #{@limits.pages} pages")
    end
  end
end
