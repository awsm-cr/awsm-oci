module Awsm::Oci
  # Result returned by `Client#pull` containing the verified WebAssembly binary
  # bytes along with its OCI manifest metadata.
  #
  # ```
  # result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
  # result.bytes.size # => 1024
  # result.digest     # => "sha256:..."
  # result.component? # => true
  # ```
  struct PullResult
    # Raw WebAssembly module or component binary bytes (SHA-256 verified).
    getter bytes : Bytes

    # Verified SHA-256 digest of the WebAssembly layer blob (`"sha256:..."`).
    getter digest : String

    # OCI media type of the pulled WebAssembly layer.
    getter media_type : String

    # Parsed OCI image manifest for the pulled artifact.
    getter manifest : Manifest

    # Whether the pulled artifact is a WebAssembly component (`true`) or a core module (`false`).
    getter? component : Bool

    # Creates a new `PullResult`.
    #
    # ```
    # result = Awsm::Oci::PullResult.new(bytes, digest, media_type, manifest, component: false)
    # ```
    def initialize(
      @bytes : Bytes,
      @digest : String,
      @media_type : String,
      @manifest : Manifest,
      @component : Bool,
    )
    end
  end

  # Result returned by `Client#push` containing the pushed reference, manifest
  # digest, config and layer digests, and generated OCI manifest.
  #
  # ```
  # result = client.push("localhost:5000/ns/app:v1", wasm_bytes, component: true)
  # puts "Pushed #{result.reference} -> #{result.digest}"
  # ```
  struct PushResult
    # The OCI reference that was pushed.
    getter reference : Reference

    # SHA-256 digest of the pushed OCI manifest (`"sha256:..."`).
    getter digest : String

    # SHA-256 digest of the pushed WebAssembly config blob (`"sha256:..."`).
    getter config_digest : String

    # SHA-256 digest of the pushed WebAssembly layer blob (`"sha256:..."`).
    getter layer_digest : String

    # Byte size of the pushed WebAssembly layer blob.
    getter size : Int64

    # The OCI image manifest that was uploaded.
    getter manifest : Manifest

    # Creates a new `PushResult`.
    #
    # ```
    # result = Awsm::Oci::PushResult.new(ref, manifest_digest, config_digest, layer_digest, size, manifest)
    # ```
    def initialize(
      @reference : Reference,
      @digest : String,
      @config_digest : String,
      @layer_digest : String,
      @size : Int64,
      @manifest : Manifest,
    )
    end
  end

  # Pure-Crystal OCI Distribution Spec v1.1 registry client for WebAssembly
  # modules and components.
  #
  # Thread-safe across concurrent Fibers and multi-threading (`-Dmt`): each
  # HTTP request uses a fresh `HTTP::Client` connection while sharing a
  # `Sync::RWLock`-protected `TokenCache`.
  #
  # ```
  # client = Awsm::Oci::Client.new(
  #   auth: Awsm::Oci::BasicAuth.new("user", "token"),
  # )
  # result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
  # ```
  class Client
    # Default `Accept` header sent when fetching OCI manifests.
    MANIFEST_ACCEPT = [
      MediaType::OCI_MANIFEST,
      MediaType::DOCKER_MANIFEST_V2,
      MediaType::OCI_INDEX,
    ].join(", ")

    # Authentication strategy used by this client.
    getter auth : Auth

    # TLS configuration (`true`, `false`, or custom `OpenSSL::SSL::Context::Client`).
    getter tls : Bool | OpenSSL::SSL::Context::Client

    # When `true`, forces plain HTTP (non-TLS) connections (e.g. for `localhost:5000`).
    getter? plain_http : Bool

    # TCP connection timeout.
    getter connect_timeout : Time::Span

    # Socket read timeout.
    getter read_timeout : Time::Span

    # Socket write timeout.
    getter write_timeout : Time::Span

    # `User-Agent` header sent on all registry and token requests.
    getter user_agent : String

    # Maximum number of HTTP redirects followed per request.
    getter max_redirects : Int32

    # Thread-safe Bearer token cache shared across requests on this client.
    getter token_cache : TokenCache

    # Creates a new OCI registry `Client`.
    #
    # Set *plain_http* to `true` when communicating with local or insecure
    # HTTP registries such as `localhost:5000`.
    #
    # ```
    # # Production TLS registry with BasicAuth (automatically exchanges for Bearer tokens)
    # client = Awsm::Oci::Client.new(
    #   auth: Awsm::Oci::BasicAuth.new("user", "token"),
    #   read_timeout: 30.seconds,
    # )
    #
    # # Local plain-HTTP registry
    # local = Awsm::Oci::Client.new(plain_http: true)
    # ```
    def initialize(
      @auth : Auth = AnonymousAuth.new,
      @tls : Bool | OpenSSL::SSL::Context::Client = true,
      @plain_http : Bool = false,
      @connect_timeout : Time::Span = 10.seconds,
      @read_timeout : Time::Span = 60.seconds,
      @write_timeout : Time::Span = 60.seconds,
      @user_agent : String = "awsm-oci/#{VERSION}",
      @max_redirects : Int32 = 5,
      @token_cache : TokenCache = TokenCache.new,
    )
    end

    # Checks OCI Distribution API v2 availability on *registry* via `GET /v2/`.
    #
    # Returns `true` if the registry responds with `200 OK` (after any
    # automatic 401 Bearer/Basic auth handshake), or `false` otherwise.
    #
    # ```
    # client.ping("ghcr.io") # => true
    # ```
    def ping(registry : String) : Bool
      response = execute_request(registry, "GET", "/v2/", scope: "")
      response.status_code == 200
    rescue Error
      false
    end

    # Queries manifest metadata via `HEAD /v2/<name>/manifests/<ref>`.
    #
    # Returns a `Descriptor` populated from the `Content-Type`,
    # `Docker-Content-Digest`, and `Content-Length` headers, or `nil` if the
    # manifest does not exist (HTTP 404).
    #
    # ```
    # if desc = client.head_manifest("ghcr.io/awsm-cr/hello:v1.0.0")
    #   puts "#{desc.digest} (#{desc.size} bytes)"
    # end
    # ```
    def head_manifest(ref : String | Reference) : Descriptor?
      parsed = resolve_ref(ref)
      path = "/v2/#{parsed.repository}/manifests/#{parsed.reference}"
      headers = HTTP::Headers{"Accept" => MANIFEST_ACCEPT}
      response = execute_request(parsed.registry, "HEAD", path, headers: headers, scope: pull_scope(parsed))

      return nil if response.status_code == 404
      check_status!(response, expected: {200})

      media_type = response.headers["Content-Type"]? || MediaType::OCI_MANIFEST
      digest = response.headers["Docker-Content-Digest"]? || parsed.digest || ""
      size = response.headers["Content-Length"]?.try(&.to_i64?) || 0_i64

      Descriptor.new(media_type: media_type, digest: digest, size: size)
    end

    # Fetches and parses the OCI `Manifest` for *ref* via
    # `GET /v2/<name>/manifests/<ref>`.
    #
    # Raises `NotFoundError` if the manifest does not exist, or `RegistryError`
    # on other HTTP failures.
    #
    # ```
    # manifest = client.fetch_manifest("ghcr.io/awsm-cr/hello:v1.0.0")
    # puts manifest.layers.size
    # ```
    def fetch_manifest(ref : String | Reference) : Manifest
      parsed = resolve_ref(ref)
      path = "/v2/#{parsed.repository}/manifests/#{parsed.reference}"
      headers = HTTP::Headers{"Accept" => MANIFEST_ACCEPT}
      response = execute_request(parsed.registry, "GET", path, headers: headers, scope: pull_scope(parsed))

      check_status!(response, expected: {200})
      Manifest.from_json(response.body)
    rescue ex : JSON::ParseException
      raise Error.new("Failed to parse OCI manifest JSON: #{ex.message}", cause: ex)
    end

    # Checks whether a blob with *digest* exists in *ref*'s repository via
    # `HEAD /v2/<name>/blobs/<digest>`.
    #
    # ```
    # exists = client.blob_exists?("localhost:5000/ns/app:v1", "sha256:...")
    # ```
    def blob_exists?(ref : String | Reference, digest : String) : Bool
      parsed = resolve_ref(ref)
      path = "/v2/#{parsed.repository}/blobs/#{digest}"
      response = execute_request(parsed.registry, "HEAD", path, scope: pull_scope(parsed))
      return true if response.status_code == 200
      return false if response.status_code == 404
      check_status!(response, expected: {200})
      false
    end

    # Downloads the blob identified by *digest* from *ref*'s repository via
    # `GET /v2/<name>/blobs/<digest>`.
    #
    # When *verify* is `true` (the default) and *digest* uses the `sha256:`
    # algorithm, computes the SHA-256 digest of the downloaded bytes and raises
    # `DigestMismatchError` if it does not match *digest*.
    #
    # ```
    # bytes = client.fetch_blob("ghcr.io/awsm-cr/hello:v1.0.0", layer.digest)
    # ```
    def fetch_blob(ref : String | Reference, digest : String, verify : Bool = true) : Bytes
      parsed = resolve_ref(ref)
      path = "/v2/#{parsed.repository}/blobs/#{digest}"
      response = execute_request(parsed.registry, "GET", path, scope: pull_scope(parsed))

      check_status!(response, expected: {200})
      bytes = response.body.to_slice.dup

      if verify && digest.starts_with?("sha256:")
        actual = Awsm::Oci.sha256_digest(bytes)
        unless actual.compare(digest, case_insensitive: true) == 0
          raise DigestMismatchError.new(digest, actual)
        end
      end

      bytes
    end

    # Pulls a WebAssembly module or component artifact from an OCI registry.
    #
    # Fetches the OCI manifest, locates the WebAssembly component or module
    # layer, downloads the layer blob, verifies its SHA-256 digest against the
    # manifest descriptor (raising `DigestMismatchError` on mismatch), and
    # returns a `PullResult`.
    #
    # Raises `UnsupportedMediaTypeError` if the manifest does not contain a
    # recognized WebAssembly layer.
    #
    # ```
    # result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
    # File.write("hello.wasm", result.bytes)
    # ```
    def pull(ref : String | Reference) : PullResult
      parsed = resolve_ref(ref)
      manifest = fetch_manifest(parsed)
      layer = manifest.wasm_layer
      unless layer
        found = manifest.layers.map(&.media_type).join(", ")
        raise UnsupportedMediaTypeError.new(
          "Manifest for #{parsed} contains no recognized WebAssembly layer (found: [#{found}])"
        )
      end

      bytes = fetch_blob(parsed, layer.digest, verify: true)
      PullResult.new(
        bytes: bytes,
        digest: layer.digest,
        media_type: layer.media_type,
        manifest: manifest,
        component: MediaType.wasm_component?(layer.media_type),
      )
    end

    # Pushes a WebAssembly module or component to an OCI registry.
    #
    # Constructs a CNCF `WasmConfig` (`MediaType::WASM_CONFIG`) and an OCI
    # `Manifest` (`MediaType::OCI_MANIFEST`), uploads the config and Wasm layer
    # blobs (skipping blobs that already exist on the registry via `HEAD`), and
    # publishes the manifest via `PUT /v2/<name>/manifests/<ref>`.
    #
    # When *single_post_upload* is `false` (default), blobs are uploaded using
    # the standard two-step monolithic flow (`POST /v2/<name>/blobs/uploads/`
    # followed by `PUT <location>?digest=<digest>`). When `true`, attempts a
    # single-request `POST /v2/<name>/blobs/uploads/?digest=<digest>` upload
    # and automatically falls back to `PUT <location>` if the registry returns
    # `202 Accepted`.
    #
    # ```
    # wasm = File.read("hello.wasm").to_slice
    # result = client.push(
    #   "localhost:5000/awsm-cr/hello:v1.0.0",
    #   wasm,
    #   component: true,
    #   annotations: {"org.opencontainers.image.title" => "hello.wasm"},
    # )
    # puts result.digest
    # ```
    def push(
      ref : String | Reference,
      wasm_bytes : Bytes,
      component : Bool = false,
      annotations : Hash(String, String)? = nil,
      config_annotations : Hash(String, String)? = nil,
      single_post_upload : Bool = false,
    ) : PushResult
      parsed = resolve_ref(ref)
      scope = push_scope(parsed)

      layer_digest = Awsm::Oci.sha256_digest(wasm_bytes)
      layer_media_type = component ? MediaType::WASM_COMPONENT_LAYER : MediaType::WASM_MODULE_LAYER

      config_obj = WasmConfig.new(
        layer_digests: [layer_digest],
        architecture: "wasm",
        os: component ? "wasip2" : "wasip1",
        component: component ? WasmComponentMetadata.new : nil,
        created: Time.utc.to_rfc3339,
      )
      config_bytes = config_obj.to_json.to_slice
      config_digest = Awsm::Oci.sha256_digest(config_bytes)

      upload_blob(parsed, config_digest, config_bytes, scope, single_post_upload: single_post_upload)
      upload_blob(parsed, layer_digest, wasm_bytes, scope, single_post_upload: single_post_upload)

      config_desc = Descriptor.new(
        media_type: MediaType::WASM_CONFIG,
        digest: config_digest,
        size: config_bytes.size.to_i64,
        annotations: config_annotations,
      )
      layer_desc = Descriptor.new(
        media_type: layer_media_type,
        digest: layer_digest,
        size: wasm_bytes.size.to_i64,
      )
      manifest = Manifest.new(
        config: config_desc,
        layers: [layer_desc],
        media_type: MediaType::OCI_MANIFEST,
        artifact_type: MediaType::WASM_CONFIG,
        annotations: annotations,
      )
      manifest_json = manifest.to_json
      manifest_bytes = manifest_json.to_slice
      computed_manifest_digest = Awsm::Oci.sha256_digest(manifest_bytes)

      path = "/v2/#{parsed.repository}/manifests/#{parsed.reference}"
      headers = HTTP::Headers{"Content-Type" => MediaType::OCI_MANIFEST}
      response = execute_request(parsed.registry, "PUT", path, headers: headers, body: manifest_bytes, scope: scope)
      check_status!(response, expected: {200, 201})

      returned_digest = response.headers["Docker-Content-Digest"]? || computed_manifest_digest

      PushResult.new(
        reference: parsed,
        digest: returned_digest,
        config_digest: config_digest,
        layer_digest: layer_digest,
        size: wasm_bytes.size.to_i64,
        manifest: manifest,
      )
    end

    # Lists available tags for *ref*'s repository via
    # `GET /v2/<name>/tags/list`.
    #
    # Optionally accepts pagination parameters *n* (maximum tag count) and
    # *last* (lexicographical cursor).
    #
    # ```
    # tags = client.list_tags("ghcr.io/awsm-cr/hello")
    # ```
    def list_tags(ref : String | Reference, n : Int32? = nil, last : String? = nil) : Array(String)
      parsed = resolve_ref(ref)
      params = URI::Params.new
      params["n"] = n.to_s if n
      params["last"] = last if last
      query = params.empty? ? "" : "?#{params}"
      path = "/v2/#{parsed.repository}/tags/list#{query}"

      response = execute_request(parsed.registry, "GET", path, scope: pull_scope(parsed))
      check_status!(response, expected: {200})

      tags_list = TagsList.from_json(response.body)
      tags_list.tags || [] of String
    rescue ex : JSON::ParseException
      raise Error.new("Failed to parse tags list JSON: #{ex.message}", cause: ex)
    end

    private def resolve_ref(ref : String | Reference) : Reference
      ref.is_a?(Reference) ? ref : Reference.parse(ref)
    end

    private def pull_scope(ref : Reference) : String
      "repository:#{ref.repository}:pull"
    end

    private def push_scope(ref : Reference) : String
      "repository:#{ref.repository}:pull,push"
    end

    private def upload_blob(
      ref : Reference,
      digest : String,
      bytes : Bytes,
      scope : String,
      single_post_upload : Bool = false,
    ) : Nil
      # Skip upload if the blob already exists on the registry
      head_path = "/v2/#{ref.repository}/blobs/#{digest}"
      head_resp = execute_request(ref.registry, "HEAD", head_path, scope: scope)
      return if head_resp.status_code == 200

      if single_post_upload
        post_path = "/v2/#{ref.repository}/blobs/uploads/?digest=#{URI.encode_www_form(digest)}"
        post_headers = HTTP::Headers{
          "Content-Type"   => "application/octet-stream",
          "Content-Length" => bytes.size.to_s,
        }
        post_resp = execute_request(ref.registry, "POST", post_path, headers: post_headers, body: bytes, scope: scope)
        return if post_resp.status_code == 201
        check_status!(post_resp, expected: {201, 202})
        finish_upload_put(ref.registry, post_resp, digest, bytes, scope)
      else
        post_path = "/v2/#{ref.repository}/blobs/uploads/"
        post_headers = HTTP::Headers{"Content-Length" => "0"}
        post_resp = execute_request(ref.registry, "POST", post_path, headers: post_headers, scope: scope)
        return if post_resp.status_code == 201
        check_status!(post_resp, expected: {201, 202})
        finish_upload_put(ref.registry, post_resp, digest, bytes, scope)
      end
    end

    private def finish_upload_put(
      registry : String,
      post_resp : HTTP::Client::Response,
      digest : String,
      bytes : Bytes,
      scope : String,
    ) : Nil
      location = post_resp.headers["Location"]?
      unless location && !location.empty?
        raise RegistryError.new(post_resp.status_code, post_resp.body, "Registry did not return a Location header for blob upload")
      end

      put_host, put_path = resolve_location(registry, location)
      separator = put_path.includes?('?') ? '&' : '?'
      put_path_with_digest = "#{put_path}#{separator}digest=#{URI.encode_www_form(digest)}"

      put_headers = HTTP::Headers{
        "Content-Type"   => "application/octet-stream",
        "Content-Length" => bytes.size.to_s,
      }
      put_resp = execute_request(put_host, "PUT", put_path_with_digest, headers: put_headers, body: bytes, scope: scope)
      check_status!(put_resp, expected: {201, 200})
    end

    private def execute_request(
      registry : String,
      method : String,
      path : String,
      headers : HTTP::Headers = HTTP::Headers.new,
      body : Bytes? = nil,
      scope : String = "",
    ) : HTTP::Client::Response
      req_headers = headers.dup
      req_headers["User-Agent"] = @user_agent

      # Attach cached Bearer token or static BearerAuth if available
      if cached = @token_cache.get(registry, scope)
        req_headers["Authorization"] = "Bearer #{cached}"
      elsif @auth.is_a?(BearerAuth)
        if header_val = @auth.header_value
          req_headers["Authorization"] = header_val
        end
      end

      response = send_with_redirects(registry, method, path, req_headers, body)

      if response.status_code == 401
        www_auth = response.headers["WWW-Authenticate"]?
        if www_auth && (challenge = Challenge.parse(www_auth))
          if challenge.bearer?
            # Evict any stale cached token before requesting a fresh one
            @token_cache.delete(registry, scope)
            token = fetch_bearer_token(challenge, registry, scope)
            retry_headers = headers.dup
            retry_headers["User-Agent"] = @user_agent
            retry_headers["Authorization"] = "Bearer #{token}"
            response = send_with_redirects(registry, method, path, retry_headers, body)
          elsif challenge.basic? && @auth.is_a?(BasicAuth)
            if header_val = @auth.header_value
              retry_headers = headers.dup
              retry_headers["User-Agent"] = @user_agent
              retry_headers["Authorization"] = header_val
              response = send_with_redirects(registry, method, path, retry_headers, body)
            end
          end
        end
      end

      response
    end

    private def fetch_bearer_token(challenge : Challenge, registry : String, fallback_scope : String) : String
      realm = challenge.realm
      unless realm && !realm.empty?
        raise AuthenticationError.new("Bearer challenge is missing a 'realm' parameter")
      end

      uri = URI.parse(realm)
      params = uri.query_params
      if service = challenge.service
        params["service"] = service
      end
      effective_scope = challenge.scope || fallback_scope
      if !effective_scope.empty?
        params["scope"] = effective_scope
      end
      uri.query = params.to_s unless params.empty?

      token_headers = HTTP::Headers{"User-Agent" => @user_agent}
      if @auth.is_a?(BasicAuth)
        if header_val = @auth.header_value
          token_headers["Authorization"] = header_val
        end
      end

      response = perform_single_uri_request(uri, "GET", token_headers, nil)
      unless response.status_code == 200
        raise AuthenticationError.new("Token server returned HTTP #{response.status_code}: #{response.body.strip}")
      end

      parsed = TokenResponse.from_json(response.body)
      token = parsed.resolved_token
      unless token && !token.empty?
        raise AuthenticationError.new("Token server response did not contain 'token' or 'access_token'")
      end

      ttl = parsed.expires_in || TokenCache::DEFAULT_TTL_SECONDS
      @token_cache.set(registry, effective_scope, token, expires_in: ttl)
      @token_cache.set(registry, fallback_scope, token, expires_in: ttl) if effective_scope != fallback_scope
      token
    rescue ex : JSON::ParseException
      raise AuthenticationError.new("Failed to parse token server response: #{ex.message}", cause: ex)
    rescue ex : URI::Error
      raise AuthenticationError.new("Invalid token server realm URI #{realm.inspect}: #{ex.message}", cause: ex)
    end

    private def send_with_redirects(
      registry : String,
      method : String,
      path : String,
      headers : HTTP::Headers,
      body : Bytes?,
    ) : HTTP::Client::Response
      current_scheme = @plain_http || @tls == false ? "http" : "https"
      current_uri = URI.parse("#{current_scheme}://#{registry}#{path}")
      current_headers = headers.dup
      current_method = method
      current_body = body

      redirects = 0
      loop do
        response = perform_single_uri_request(current_uri, current_method, current_headers, current_body)
        if redirect_status?(response.status_code) && (location = response.headers["Location"]?)
          redirects += 1
          if redirects > @max_redirects
            raise Error.new("Too many HTTP redirects (max #{@max_redirects})")
          end

          next_uri = current_uri.resolve(location)
          # Strip Authorization header when redirecting to a different host
          if next_uri.host != current_uri.host || next_uri.port != current_uri.port
            current_headers.delete("Authorization")
          end

          if response.status_code == 303
            current_method = "GET"
            current_body = nil
          end

          current_uri = next_uri
          next
        end

        return response
      end
    end

    private def perform_single_uri_request(
      uri : URI,
      method : String,
      headers : HTTP::Headers,
      body : Bytes?,
    ) : HTTP::Client::Response
      host = uri.host
      raise Error.new("Missing host in URI: #{uri}") unless host

      use_tls : Bool | OpenSSL::SSL::Context::Client = if uri.scheme == "http"
        false
      elsif @plain_http
        false
      else
        @tls
      end

      client = HTTP::Client.new(host, port: uri.port, tls: use_tls)
      client.connect_timeout = @connect_timeout
      client.read_timeout = @read_timeout
      client.write_timeout = @write_timeout

      request_target = uri.request_target
      begin
        client.exec(method, request_target, headers: headers, body: body)
      ensure
        client.close
      end
    rescue ex : IO::Error | Socket::Error
      raise Error.new("HTTP #{method} #{uri} failed: #{ex.message}", cause: ex)
    end

    private def resolve_location(registry : String, location : String) : {String, String}
      if location.starts_with?("http://") || location.starts_with?("https://")
        uri = URI.parse(location)
        host = uri.host || registry
        host_with_port = uri.port ? "#{host}:#{uri.port}" : host
        {host_with_port, uri.request_target}
      else
        path = location.starts_with?('/') ? location : "/#{location}"
        {registry, path}
      end
    end

    private def redirect_status?(status_code : Int32) : Bool
      status_code == 301 || status_code == 302 || status_code == 303 || status_code == 307 || status_code == 308
    end

    private def check_status!(response : HTTP::Client::Response, expected : Tuple) : Nil
      return if expected.includes?(response.status_code)

      case response.status_code
      when 401, 403
        raise AuthenticationError.new("Registry authentication failed (HTTP #{response.status_code}): #{response.body.strip}")
      when 404
        raise NotFoundError.new("OCI resource not found (HTTP 404): #{response.body.strip}")
      else
        raise RegistryError.new(response.status_code, response.body)
      end
    end
  end
end
