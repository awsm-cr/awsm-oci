require "./spec_helper"

private def index_json(*entries) : String
  Index.new(entries.to_a).to_json
end

private def entry(digest : ContentDigest, size : Int, os : String, architecture = "wasm") : Descriptor
  Descriptor.new(MediaType::OCI_MANIFEST, digest, size.to_i64, platform: Platform.new(architecture, os))
end

describe Client do
  it "round-trips a module in the CNCF layout" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      pushed = client.push("#{registry.host}/a/mod:v1", WASM_MODULE, annotations: {"k" => "v"}, author: "me", created: Time.utc(2024, 1, 2))
      pulled = client.pull("#{registry.host}/a/mod:v1")

      pulled.bytes.should eq WASM_MODULE
      pulled.component?.should be_false
      pulled.reference.should eq pushed.reference
      pulled.reference.digest.should eq pushed.descriptor.digest
      pulled.manifest.annotations.should eq({"k" => "v"})
      pulled.manifest.config.media_type.should eq "application/vnd.wasm.config.v0+json"
      pulled.manifest.layers.map(&.media_type).should eq ["application/wasm"]

      config = client.fetch_config(pulled.reference, pulled.manifest)
      config.architecture.should eq "wasm"
      config.os.should eq "wasip1"
      config.component.should be_nil
      config.author.should eq "me"
      config.created.should eq "2024-01-02T00:00:00Z"
      config.layer_digests.should eq [ContentDigest.of(WASM_MODULE)]
    end
  end

  it "records the interface of a component" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      client.push("#{registry.host}/a/comp", WASM_COMPONENT, world: "wasi:http/proxy@0.2.0")
      pulled = client.pull("#{registry.host}/a/comp")
      pulled.component?.should be_true
      config = client.fetch_config(pulled.reference, pulled.manifest)
      config.os.should eq "wasip2"
      summary = config.component.should_not be_nil
      summary.imports.should eq ["a:b/c@1.0.0", "r"]
      summary.exports.should eq ["again"]
      summary.target.should eq "wasi:http/proxy@0.2.0"
    end
  end

  it "does not upload what the registry has, and pushes reproducibly" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      first = client.push("#{registry.host}/a/b:1", WASM_MODULE)
      uploads = registry.server.seen.count(&.path.includes?("/uploads/"))
      client.push("#{registry.host}/a/b:2", WASM_MODULE).descriptor.should eq first.descriptor
      registry.server.seen.count(&.path.includes?("/uploads/")).should eq uploads
    end
  end

  it "refuses to push something other than WebAssembly" do
    expect_raises(UnsupportedArtifactError) { Client.new.push("localhost:1/a/b", "#!/bin/sh".to_slice) }
  end

  it "checks a pinned push before sending anything" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      expect_raises(DigestMismatchError) { client.push("#{registry.host}/a/b@sha256:#{"0" * 64}", WASM_MODULE) }
      registry.server.seen.should be_empty
      pinned = client.push("#{registry.host}/a/b:1", WASM_MODULE).reference
      by_digest = ImageReference.new(pinned.registry, "a/c", digest: pinned.digest)
      client.push(by_digest, WASM_MODULE).reference.should eq by_digest
      client.pull(by_digest).bytes.should eq WASM_MODULE
    end
  end

  it "uploads in chunks, honouring the registry's minimum" do
    MockRegistry.open do |registry|
      client = client_for(registry.server, chunk_size: 3)
      client.push("#{registry.host}/a/b:1", WASM_MODULE)
      client.pull("#{registry.host}/a/b:1").bytes.should eq WASM_MODULE
      ranges = registry.server.seen.select(&.method.== "PATCH").map(&.headers["Content-Range"])
      ranges.first(3).should eq ["0-2", "3-5", "6-7"]

      registry.min_chunk = 5
      client.push("#{registry.host}/a/c:1", WASM_MODULE)
      ranges = registry.server.seen.select { |seen| seen.method == "PATCH" && seen.path.starts_with?("/v2/a/c/") }.map(&.headers["Content-Range"])
      ranges.first(2).should eq ["0-4", "5-7"]
    end
    expect_raises(ArgumentError) { Client.new(chunk_size: 0) }
  end

  it "selects a platform from an index" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      mod = client.push("#{registry.host}/a/b:mod", WASM_MODULE).descriptor
      comp = client.push("#{registry.host}/a/b:comp", WASM_COMPONENT).descriptor
      other = entry(ContentDigest.of(Bytes[1]), 1, "linux", "amd64")
      registry.put_manifest("a/b", "multi", MediaType::OCI_INDEX, index_json(other, entry(mod.digest, mod.size, "wasip1"), entry(comp.digest, comp.size, "wasip2")))
      registry.put_manifest("a/b", "native", MediaType::OCI_INDEX, index_json(other))
      registry.put_manifest("a/b", "lying", MediaType::OCI_INDEX, index_json(entry(mod.digest, mod.size + 1, "wasip1")))

      client.pull("#{registry.host}/a/b:multi").component?.should be_true
      client.pull("#{registry.host}/a/b:multi", systems: ["wasip1"]).bytes.should eq WASM_MODULE
      client.resolve("#{registry.host}/a/b:multi").descriptor.digest.should eq comp.digest
      client.fetch("#{registry.host}/a/b:multi").index.manifests.size.should eq 3
      expect_raises(UnsupportedArtifactError, "index") { client.fetch("#{registry.host}/a/b:multi").manifest }
      expect_raises(UnsupportedArtifactError, "no WebAssembly") { client.pull("#{registry.host}/a/b:native") }
      expect_raises(DigestMismatchError) { client.pull("#{registry.host}/a/b:lying") }
    end
  end

  it "answers existence queries" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      client.ping(registry.host).should be_true
      pushed = client.push("#{registry.host}/a/b:1", WASM_MODULE)
      client.head("#{registry.host}/a/b:1").should eq pushed.descriptor
      client.head("#{registry.host}/a/b:2").should be_nil
      client.blob_exists?("#{registry.host}/a/b", ContentDigest.of(WASM_MODULE)).should be_true
      client.blob_exists?("#{registry.host}/a/b", ContentDigest.of(Bytes[1])).should be_false
      expect_raises(NotFoundError) { client.pull("#{registry.host}/a/b:2") }
    end
  end

  it "follows pagination of tags" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      7.times { |i| client.push("#{registry.host}/a/b:t#{i}", WASM_MODULE) }
      expected = Array.new(7) { |i| "t#{i}" }
      client.tags("#{registry.host}/a/b").should eq expected
      registry.page_size = 3
      client.tags("#{registry.host}/a/b").should eq expected
      client.tags("#{registry.host}/a/b", page_size: 2).should eq expected
      client_for(registry.server, limits: Limits.new(pages: 3)).tags("#{registry.host}/a/b").should eq expected
      expect_raises(LimitExceededError) { client_for(registry.server, limits: Limits.new(pages: 2)).tags("#{registry.host}/a/b") }
    end
  end

  {true, false}.each do |api|
    it "tracks referrers #{api ? "through the API" : "through the fallback tag"}" do
      MockRegistry.open do |registry|
        registry.referrers_api = api
        registry.page_size = 1
        client = client_for(registry.server)
        subject = client.push("#{registry.host}/a/b:1", WASM_MODULE)
        client.referrers(subject.reference).should be_empty
        one = client.push("#{registry.host}/a/b:r1", WASM_MODULE, subject: subject.descriptor, annotations: {"n" => "1"})
        two = client.push("#{registry.host}/a/b:r2", WASM_MODULE, subject: subject.descriptor, annotations: {"n" => "2"})
        client.push("#{registry.host}/a/b:r2", WASM_MODULE, subject: subject.descriptor, annotations: {"n" => "2"})
        client.referrers(subject.reference).map(&.digest).sort_by!(&.to_s).should eq [one, two].map(&.descriptor.digest).sort_by!(&.to_s)
        client.referrers(subject.reference, artifact_type: MediaType::WASM_CONFIG).size.should eq 2
        client.referrers(subject.reference, artifact_type: "other/type").should be_empty
        client.tags("#{registry.host}/a/b").includes?(Awsm::Oci.referrers_tag(subject.descriptor.digest)).should eq !api
        expect_raises(InvalidReferenceError) { client.referrers("#{registry.host}/a/b:1") }
      end
    end
  end

  it "streams a blob to an IO" do
    MockRegistry.open do |registry|
      client = client_for(registry.server)
      manifest = client.push("#{registry.host}/a/b:1", WASM_MODULE).manifest
      output = IO::Memory.new
      client.fetch_blob("#{registry.host}/a/b", manifest.wasm_layer, output)
      output.to_slice.should eq WASM_MODULE
    end
  end

  it "authenticates with Basic, token exchange and refresh tokens" do
    MockRegistry.open do |registry|
      registry.credential = basic
      ref = "#{registry.host}/a/b:1"
      client_for(registry.server, credential: basic).push(ref, WASM_MODULE)
      # Challenged once, then authenticated up front.
      registry.server.seen.count(&.authorization.nil?).should eq 1

      registry.token_auth = true
      {basic, RefreshToken.new("refresh me")}.each do |credential|
        client = client_for(registry.server, credential: credential)
        client.push(ref, WASM_MODULE)
        client.pull(ref).bytes.should eq WASM_MODULE
        before = registry.server.seen.count(&.path.== "/token")
        client.pull(ref)
        registry.server.seen.count(&.path.== "/token").should eq before
      end
      # The challenge asks for another repository, which must be ignored.
      registry.server.seen.select(&.path.== "/token").each do |seen|
        (seen.query + String.new(seen.body)).should_not contain "other"
      end

      {nil, basic("user", "wrong"), RefreshToken.new("wrong"), BearerToken.new("wrong")}.each do |credential|
        expect_raises(AuthenticationError) { client_for(registry.server, credential: credential).pull(ref) }
      end
    end
  end

  it "can be shared between fibers" do
    MockRegistry.open do |registry|
      registry.credential = basic
      registry.token_auth = true
      client = client_for(registry.server, credential: basic)
      client.push("#{registry.host}/a/b:1", WASM_COMPONENT)
      results = Channel(Bytes | Exception).new
      16.times do
        spawn do
          results.send(client.pull("#{registry.host}/a/b:1").bytes)
        rescue ex
          results.send(ex)
        end
      end
      16.times { results.receive.should eq WASM_COMPONENT }
    end
  end
end
