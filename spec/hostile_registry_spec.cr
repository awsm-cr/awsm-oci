require "./spec_helper"
require "openssl"

private ZEROES = "sha256:#{"0" * 64}"

private def manifest_for(digest : String, size : Int = WASM_MODULE.size, type = "application/wasm") : String
  %({"schemaVersion":2,"mediaType":"#{MediaType::OCI_MANIFEST}",
    "config":{"mediaType":"#{MediaType::WASM_CONFIG}","digest":"#{ZEROES}","size":2},
    "layers":[{"mediaType":"#{type}","digest":"#{digest}","size":#{size}}]})
end

private MODULE_DIGEST = ContentDigest.of(WASM_MODULE).to_s

# Registry that serves *manifest* for every manifest and hands everything else
# to the block.
private def with_registry(manifest : String = manifest_for(MODULE_DIGEST), &blobs : HTTP::Server::Context ->)
  TestServer.new do |context, _|
    if context.request.path.includes?("/manifests/")
      context.response.content_type = MediaType::OCI_MANIFEST
      context.response.print manifest
    else
      blobs.call(context)
    end
  end
end

private def redirect(context, location : String, status = 307) : Nil
  context.response.status_code = status
  context.response.headers["Location"] = location
end

# Server that asks everyone for credentials, naming itself as token server.
private def thief : TestServer
  TestServer.new do |context, _|
    if context.request.path == "/token"
      context.response.print %({"token":"x"})
    else
      context.response.status_code = 401
      context.response.headers["WWW-Authenticate"] = %(Bearer realm="http://#{context.request.headers["Host"]}/token", Basic realm="x")
    end
  end
end

private SECRETS = [basic, BearerToken.new("tok"), RefreshToken.new("refresh")] of Credential

# Whether *server* saw any of `SECRETS`, as opposed to a token it issued itself.
private def leaked?(server : TestServer) : Bool
  server.seen.any? do |seen|
    seen.authorization.in?(basic.authorization, "Bearer tok") || String.new(seen.body).includes?("refresh_token=refresh")
  end
end

describe "a hostile registry" do
  describe "content" do
    it "cannot substitute a manifest pinned by digest" do
      registry = with_registry { |context| context.response.write WASM_MODULE }
      expect_raises(DigestMismatchError) { client_for(registry).pull("#{registry.host}/a/b@#{ZEROES}") }
      expect_raises(DigestMismatchError) { client_for(registry).pull("#{registry.host}/a/b:tag@#{ZEROES}") }
      expect_raises(DigestMismatchError) { client_for(registry).pull("#{registry.host}/a/b@sha512:#{"0" * 128}") }
      digest = ContentDigest.of(manifest_for(MODULE_DIGEST).to_slice, :sha512)
      client_for(registry).pull("#{registry.host}/a/b@#{digest}").bytes.should eq WASM_MODULE
    end

    it "cannot substitute a layer" do
      sha512 = ContentDigest.of(WASM_MODULE, :sha512).to_s
      {MODULE_DIGEST, sha512}.each do |digest|
        tampered = WASM_MODULE.dup
        tampered[7] = 1
        served = tampered
        registry = with_registry(manifest_for(digest)) { |context| context.response.write served }
        expect_raises(DigestMismatchError) { client_for(registry).pull("#{registry.host}/a/b") }
        served = WASM_MODULE
        client_for(registry).pull("#{registry.host}/a/b").bytes.should eq WASM_MODULE
        served = WASM_MODULE[0, 7]
        expect_raises(DigestMismatchError) { client_for(registry).pull("#{registry.host}/a/b") }
      end
    end

    it "cannot use digests that would not be verified or that alter request paths" do
      [
        "md5:#{"0" * 32}", "sha384:#{"0" * 96}", "sha512:#{"0" * 64}", "sha256:#{"A" * 64}", "sha256:#{"0" * 63}",
        "../../../../admin?x=", "sha256:../../../admin", "sha256:", "", "#{ZEROES}\\n", "#{ZEROES}/../x",
      ].each do |digest|
        registry = with_registry(manifest_for(digest)) { |context| context.response.write WASM_MODULE }
        expect_raises(InvalidDigestError) { client_for(registry).pull("#{registry.host}/a/b") }
        registry.seen.map(&.path).should eq ["/v2/a/b/manifests/latest"]
      end
    end

    it "cannot serve an artifact that can be read in two ways" do
      both = manifest_for(MODULE_DIGEST).sub(%("config"), %("manifests":[],"config"))
      {
        both,
        both.sub(MediaType::OCI_MANIFEST, MediaType::OCI_INDEX),
        manifest_for(MODULE_DIGEST).sub(MediaType::OCI_MANIFEST, MediaType::DOCKER_MANIFEST),
        manifest_for(MODULE_DIGEST).sub(%("schemaVersion":2), %("schemaVersion":1)),
        manifest_for(MODULE_DIGEST, type: "application/vnd.oci.image.layer.v1.tar+gzip"),
        %({"schemaVersion":2,"mediaType":"#{MediaType::OCI_MANIFEST}","config":{"mediaType":"x","digest":"#{ZEROES}","size":2},"layers":[]}),
      }.each do |manifest|
        registry = with_registry(manifest) { |context| context.response.write WASM_MODULE }
        expect_raises(UnsupportedArtifactError) { client_for(registry).pull("#{registry.host}/a/b") }
      end
    end

    it "cannot serve several layers, as the layout forbids" do
      layer = %({"mediaType":"application/wasm","digest":"#{MODULE_DIGEST}","size":8})
      registry = with_registry(manifest_for(MODULE_DIGEST).sub(%("layers":[), %("layers":[#{layer},))) { |context| context.response.write WASM_MODULE }
      expect_raises(UnsupportedArtifactError, "exactly one") { client_for(registry).pull("#{registry.host}/a/b") }
    end

    it "cannot pass off other content as WebAssembly" do
      text = "#!/bin/sh"
      registry = with_registry(manifest_for(ContentDigest.of(text.to_slice).to_s, text.size)) { |context| context.response.print text }
      expect_raises(UnsupportedArtifactError) { client_for(registry).pull("#{registry.host}/a/b") }
    end

    it "gets typed errors for malformed documents" do
      {
        "", "null", "[]", "{", "\xff", "[" * 100_000,
        manifest_for(MODULE_DIGEST).sub(%("size":8), %("size":99999999999999999999999)),
        manifest_for(MODULE_DIGEST).sub(%("size":8), %("size":1e99)),
        manifest_for(MODULE_DIGEST).sub(%("size":8), %("size":-1)),
        manifest_for(MODULE_DIGEST).sub(%("schemaVersion":2), %("schemaVersion":99999999999)),
      }.each do |manifest|
        registry = with_registry(manifest) { |context| context.response.write WASM_MODULE }
        expect_raises(UnsupportedArtifactError) { client_for(registry).pull("#{registry.host}/a/b") }
      end
    end

    it "cannot smuggle terminal escapes into error messages" do
      registry = TestServer.new do |context, _|
        context.response.status_code = 500
        context.response.print "\e[2J" + "x" * 10_000
      end
      error = expect_raises(RegistryError) { client_for(registry).pull("#{registry.host}/a/b") }
      error.message.to_s.should_not contain '\e'
      error.message.to_s.size.should be < 600
      error.status_code.should eq 500
    end
  end

  describe "credentials" do
    it "are not sent to another registry" do
      registry, other = thief, thief
      client = client_for(registry, other, credential: basic)
      expect_raises(Awsm::Oci::Error) { client.pull("#{other.host}/a/b") }
      leaked?(other).should be_false
      expect_raises(Awsm::Oci::Error) { client.pull("#{registry.host}/a/b") }
      leaked?(registry).should be_true
    end

    it "do not follow a redirect to another origin or its challenge" do
      SECRETS.each do |secret|
        evil = thief
        registry = with_registry { |context| redirect(context, "http://#{evil.host}/blob") }
        expect_raises(AuthenticationError) { client_for(registry, credential: secret).pull("#{registry.host}/a/b") }
        evil.seen.map(&.path).should eq ["/blob"]
        leaked?(evil).should be_false
      end
    end

    it "do not follow a redirect to another name of the same server" do
      registry = uninitialized TestServer
      registry = with_registry do |context|
        next context.response.write WASM_MODULE if context.request.path == "/blob"
        redirect(context, "http://#{registry.alias_host}/blob")
      end
      client_for(registry, credential: BearerToken.new("tok")).pull("#{registry.host}/a/b").bytes.should eq WASM_MODULE
      registry.seen.map(&.authorization).should eq ["Bearer tok", "Bearer tok", nil]
    end

    it "stay dropped when a foreign server redirects back" do
      registry = uninitialized TestServer
      evil = TestServer.new { |context, _| redirect(context, "http://#{registry.host}/confused-deputy") }
      registry = with_registry do |context|
        next context.response.write WASM_MODULE if context.request.path == "/confused-deputy"
        redirect(context, "http://#{evil.host}/x")
      end
      client_for(registry, credential: BearerToken.new("tok")).pull("#{registry.host}/a/b")
      registry.seen.last.authorization.should be_nil
      registry.seen.last.path.should eq "/confused-deputy"
    end

    it "do not follow an upload location to another origin" do
      SECRETS.each do |secret|
        evil = thief
        registry = TestServer.new do |context, _|
          if context.request.method == "HEAD"
            context.response.status_code = 404
          else
            context.response.status_code = 202
            context.response.headers["Location"] = "http://#{evil.host}/up?sig=1"
          end
        end
        {nil, 4}.each do |chunk_size|
          client = client_for(registry, credential: secret, chunk_size: chunk_size)
          expect_raises(AuthenticationError) { client.push("#{registry.host}/a/b", WASM_MODULE) }
        end
        evil.seen.map(&.method).should eq ["PUT", "PATCH"]
        leaked?(evil).should be_false
      end
    end

    it "do not follow a redirect of the token server" do
      evil = thief
      registry = TestServer.new do |context, _|
        next redirect(context, "http://#{evil.host}/token") if context.request.path == "/token"
        context.response.status_code = 401
        context.response.headers["WWW-Authenticate"] = %(Bearer realm="http://#{context.request.headers["Host"]}/token")
      end
      expect_raises(AuthenticationError) { client_for(registry, credential: basic).pull("#{registry.host}/a/b") }
      evil.seen.should be_empty
    end

    it "are not used on a next page elsewhere" do
      evil = thief
      registry = TestServer.new do |context, _|
        context.response.headers["Link"] = %(<http://#{evil.host}/more>; rel="next")
        context.response.print %({"tags":["a"]})
      end
      expect_raises(ProtocolError) { client_for(registry, credential: basic).tags("#{registry.host}/a/b") }
      evil.seen.should be_empty
    end

    it "cannot be turned into a request injection by a token" do
      registry = TestServer.new do |context, _|
        next context.response.print({token: "a\r\nX-Evil: 1"}.to_json) if context.request.path == "/token"
        context.response.status_code = 401
        context.response.headers["WWW-Authenticate"] = %(Bearer realm="http://#{context.request.headers["Host"]}/token")
      end
      expect_raises(AuthenticationError) { client_for(registry).pull("#{registry.host}/a/b") }
    end

    it "are not repeated forever" do
      registry = thief
      expect_raises(AuthenticationError) { client_for(registry, credential: basic).pull("#{registry.host}/a/b") }
      registry.seen.map(&.path).should eq ["/v2/a/b/manifests/latest", "/token", "/v2/a/b/manifests/latest"]
    end
  end

  describe "resources" do
    it "cannot exceed the announced size or the limits" do
      chunk = "a" * (1 << 20)
      sent = Atomic(Int32).new(0)
      flood = ->(context : HTTP::Server::Context) do
        64.times { context.response.print chunk; context.response.flush; sent.add(1) }
      end
      registry = with_registry(&flood)
      expect_raises(LimitExceededError) { client_for(registry).pull("#{registry.host}/a/b") }
      sent.get.should be < 32

      registry = TestServer.new { |context, _| flood.call(context) }
      expect_raises(LimitExceededError) { client_for(registry).pull("#{registry.host}/a/b") }
      expect_raises(LimitExceededError) { client_for(registry).tags("#{registry.host}/a/b") }

      registry = with_registry(manifest_for(MODULE_DIGEST, Int64::MAX)) { |context| context.response.write WASM_MODULE }
      expect_raises(LimitExceededError) { client_for(registry).pull("#{registry.host}/a/b") }
    end

    it "cannot redirect or paginate forever" do
      registry = uninitialized TestServer
      registry = TestServer.new do |context, _|
        next redirect(context, "/again") unless context.request.path.includes?("/tags/")
        context.response.headers["Link"] = "</v2/a/b/tags/list?n=1>; rel=next"
        context.response.print %({"tags":["a"]})
      end
      client = client_for(registry, limits: Limits.new(pages: 10, redirects: 3))
      expect_raises(LimitExceededError) { client.pull("#{registry.host}/a/b") }
      registry.seen.size.should eq 4
      expect_raises(LimitExceededError) { client.tags("#{registry.host}/a/b") }
      registry.seen.size.should eq 14
    end

    it "cannot hold a request open by staying silent or trickling" do
      silent = with_raw_server { |socket| socket.gets }
      trickling = with_raw_server do |socket|
        socket << "HTTP/1.1 200 OK\r\nX: "
        loop { socket << "a"; socket.flush; sleep 10.milliseconds }
      end
      {silent, trickling}.each do |host|
        timeouts = Timeouts.new(idle: 200.milliseconds, total: 500.milliseconds)
        client = Client.new(plain_http: [host], timeouts: timeouts)
        elapsed = Time.measure do
          expect_raises(TransportError) { client.pull("#{host}/a/b") }
        end
        elapsed.should be < 3.seconds
      end
    end

    it "gets typed errors for malformed HTTP" do
      [
        "", "garbage\r\n\r\n", "HTTP/1.1 abc\r\n\r\n", "HTTP/9.9 200 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nX: #{"a" * 100_000}\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nabc", "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "HTTP/1.1 100 Continue\r\n\r\n" * 50,
      ].each do |reply|
        host = with_raw_server { |socket| socket << reply; socket.flush }
        expect_raises(Awsm::Oci::Error) { Client.new(plain_http: [host]).pull("#{host}/a/b") }
      end
    end
  end

  it "can refuse an upload without reading it" do
    host = with_raw_server do |socket|
      socket << "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
      socket.flush
      # Reset the connection while the client is still sending.
      sleep 50.milliseconds
    end
    session = Awsm::Oci::Transport.new(Timeouts.new, OpenSSL::SSL::Context::Client.new, "test")
    address = Awsm::Oci::Address.parse("http://#{host}/up")
    status = session.exchange(address, "PUT", HTTP::Headers.new, Bytes.new(1 << 20), session.deadline, &.status_code)
    status.should eq 403
  end

  it "cannot lead the client away from HTTP" do
    ["file:///etc/passwd", "http://user:pw@127.0.0.1/", "http://127.0.0.1:99999/", "http://127.0.0.1:x/", "http:///x", "http://a b/"].each do |location|
      registry = with_registry { |context| redirect(context, location) }
      expect_raises(ProtocolError) { client_for(registry).pull("#{registry.host}/a/b") }
    end
  end

  it "cannot claim to have received other content" do
    MockRegistry.open do |registry|
      # An upload whose acknowledged range disagrees with what was sent.
      server = TestServer.new do |context, _|
        context.response.status_code = context.request.method == "HEAD" ? 404 : 202
        context.response.headers["Location"] = "/up"
        context.response.headers["Range"] = "0-100"
      end
      expect_raises(ProtocolError) { client_for(server, chunk_size: 4).push("#{server.host}/a/b", WASM_MODULE) }
    end
  end
end

describe "TLS" do
  it "is not abandoned by redirects, upload locations, pages or token realms" do
    secure = Awsm::Oci::Address.parse("https://reg.example/v2/x")
    expect_raises(ProtocolError, "HTTPS") { secure.resolve("http://reg.example/x") }
    expect_raises(ProtocolError, "HTTPS") { secure.resolve("http://reg.example:443/x") }
    secure.resolve("//other.example/x").origin.to_s.should eq "https://other.example:443"
    secure.resolve("/x").origin.should eq secure.origin
    secure.resolve("https://REG.example:443/x").origin.should eq secure.origin
    secure.resolve("https://reg.example:444/x").origin.should_not eq secure.origin
    Awsm::Oci::Address.parse("http://reg.example:443/").origin.should_not eq secure.origin
  end

  it "applies to every registry not listed as plain HTTP, and verifies certificates" do
    listed = TestServer.new { |context, _| context.response.status_code = 200 }
    client_for(listed).ping(listed.host).should be_true
    expect_raises(TransportError) { Client.new.ping(listed.host) }
    listed.seen.size.should eq 1

    with_tls_registry do |host, context|
      expect_raises(TransportError, /certificate/i) { Client.new.ping(host) }
      Client.new(tls: context).ping(host).should be_true
      # Trusted issuer, wrong name.
      expect_raises(TransportError, /certificate/i) { Client.new(tls: context).ping(host.sub("localhost", "127.0.0.1")) }
    end
  end

  it "is not abandoned by a plain HTTP token realm" do
    evil = thief
    with_tls_registry(realm: "http://#{evil.host}/token") do |host, context|
      client = Client.new(credentials: StaticCredentials.new({host => basic}), tls: context, plain_http: [evil.host])
      expect_raises(ProtocolError, "plain HTTP") { client.pull("#{host}/a/b") }
      evil.seen.should be_empty
    end
  end
end
