require "./spec_helper"

describe Awsm::Oci::Client do
  it "pings the OCI v2 registry endpoint" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      client.ping(registry.host).should be_true
    ensure
      registry.close
    end
  end

  it "pushes and pulls a WebAssembly core module (two-step monolithic upload)" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      ref = "#{registry.host}/awsm-cr/hello-mod:v1.0.0"

      push_res = client.push(
        ref,
        SAMPLE_WASM_MODULE,
        component: false,
        annotations: {"org.opencontainers.image.title" => "hello-mod.wasm"},
      )

      push_res.size.should eq(SAMPLE_WASM_MODULE.size.to_i64)
      push_res.layer_digest.should eq(Awsm::Oci.sha256_digest(SAMPLE_WASM_MODULE))
      push_res.digest.starts_with?("sha256:").should be_true
      push_res.manifest.component?.should be_false
      registry.blob_upload_put_count.should eq(2) # config + layer

      # Pushing the same artifact again should skip uploading the existing layer blob via HEAD
      # (config may also be deduplicated if created within the same RFC 3339 second)
      client.push("#{registry.host}/awsm-cr/hello-mod:v1.0.1", SAMPLE_WASM_MODULE, component: false)
      registry.blob_upload_put_count.should be <= 3

      pull_res = client.pull(ref)
      pull_res.bytes.should eq(SAMPLE_WASM_MODULE)
      pull_res.digest.should eq(push_res.layer_digest)
      pull_res.media_type.should eq(Awsm::Oci::MediaType::WASM_MODULE_LAYER)
      pull_res.component?.should be_false
      pull_res.manifest.annotations.should eq({"org.opencontainers.image.title" => "hello-mod.wasm"})

      # head_manifest & blob_exists?
      head = client.head_manifest(ref).not_nil!
      head.digest.should eq(push_res.digest)
      head.size.should be > 0
      client.blob_exists?(ref, push_res.layer_digest).should be_true
      client.blob_exists?(ref, "sha256:" + ("0" * 64)).should be_false
    ensure
      registry.close
    end
  end

  it "pushes and pulls a WebAssembly component (single-request ?digest= upload)" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      ref = "#{registry.host}/awsm-cr/hello-comp:v2.0.0"

      push_res = client.push(
        ref,
        SAMPLE_WASM_COMPONENT,
        component: true,
        single_post_upload: true,
      )

      push_res.manifest.component?.should be_true
      registry.blob_upload_put_count.should eq(0) # single-POST succeeded with 201 Created

      pull_res = client.pull(ref)
      pull_res.bytes.should eq(SAMPLE_WASM_COMPONENT)
      pull_res.digest.should eq(Awsm::Oci.sha256_digest(SAMPLE_WASM_COMPONENT))
      pull_res.media_type.should eq(Awsm::Oci::MediaType::WASM_COMPONENT_LAYER)
      pull_res.component?.should be_true

      # Verify config blob encodes wasip2 + component metadata
      config_bytes = client.fetch_blob(ref, pull_res.manifest.config.digest)
      config = Awsm::Oci::WasmConfig.from_json(String.new(config_bytes))
      config.os.should eq("wasip2")
      config.component.should_not be_nil
    ensure
      registry.close
    end
  end

  it "performs Bearer 401 challenge-response auth and caches tokens" do
    registry = MockOciRegistry.new(
      require_bearer_auth: true,
      expected_username: "awsm-user",
      expected_password: "awsm-password",
    )
    begin
      auth = Awsm::Oci::BasicAuth.new("awsm-user", "awsm-password")
      client = Awsm::Oci::Client.new(auth: auth, plain_http: true)
      ref = "#{registry.host}/private/app:v1"

      client.push(ref, SAMPLE_WASM_COMPONENT, component: true)
      tokens_after_push = registry.token_request_count
      tokens_after_push.should eq(1)

      # Pull with same client: first pull gets a pull-scoped token, second pull uses cache
      r1 = client.pull(ref)
      r1.bytes.should eq(SAMPLE_WASM_COMPONENT)
      tokens_after_first_pull = registry.token_request_count

      r2 = client.pull(ref)
      r2.bytes.should eq(SAMPLE_WASM_COMPONENT)
      registry.token_request_count.should eq(tokens_after_first_pull)

      # Invalid credentials raise AuthenticationError
      bad_client = Awsm::Oci::Client.new(
        auth: Awsm::Oci::BasicAuth.new("awsm-user", "wrong-password"),
        plain_http: true,
      )
      expect_raises(Awsm::Oci::AuthenticationError) do
        bad_client.pull(ref)
      end
    ensure
      registry.close
    end
  end

  it "detects tampered blobs and raises DigestMismatchError" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      ref = "#{registry.host}/awsm-cr/tampered:v1"
      push_res = client.push(ref, SAMPLE_WASM_MODULE, component: false)

      registry.tamper_blobs = true

      ex = expect_raises(Awsm::Oci::DigestMismatchError) do
        client.pull(ref)
      end
      ex.expected.should eq(push_res.layer_digest)
      ex.actual.should_not eq(push_res.layer_digest)
    ensure
      registry.close
    end
  end

  it "follows HTTP redirects on blob downloads" do
    registry = MockOciRegistry.new(redirect_blobs: true)
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      ref = "#{registry.host}/awsm-cr/redirected:v1"
      client.push(ref, SAMPLE_WASM_MODULE)

      pull_res = client.pull(ref)
      pull_res.bytes.should eq(SAMPLE_WASM_MODULE)
    ensure
      registry.close
    end
  end

  it "lists tags and handles 404 NotFoundError" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      client.push("#{registry.host}/awsm-cr/tagged:v1.0.0", SAMPLE_WASM_MODULE)
      client.push("#{registry.host}/awsm-cr/tagged:v1.1.0", SAMPLE_WASM_MODULE)
      client.push("#{registry.host}/awsm-cr/tagged:v2.0.0", SAMPLE_WASM_MODULE)

      tags = client.list_tags("#{registry.host}/awsm-cr/tagged")
      tags.should eq(["v1.0.0", "v1.1.0", "v2.0.0"])

      paginated = client.list_tags("#{registry.host}/awsm-cr/tagged", n: 2, last: "v1.0.0")
      paginated.should eq(["v1.1.0", "v2.0.0"])

      # Missing manifest / repo
      client.head_manifest("#{registry.host}/awsm-cr/missing:v1").should be_nil

      expect_raises(Awsm::Oci::NotFoundError) do
        client.fetch_manifest("#{registry.host}/awsm-cr/missing:v1")
      end

      expect_raises(Awsm::Oci::NotFoundError) do
        client.list_tags("#{registry.host}/awsm-cr/missing")
      end
    ensure
      registry.close
    end
  end

  it "raises UnsupportedMediaTypeError when manifest has no Wasm layer" do
    registry = MockOciRegistry.new
    begin
      client = Awsm::Oci::Client.new(plain_http: true)
      empty_bytes = "{}".to_slice
      empty_digest = Awsm::Oci.sha256_digest(empty_bytes)
      manifest = Awsm::Oci::Manifest.new(
        config: Awsm::Oci::Descriptor.new(Awsm::Oci::MediaType::OCI_EMPTY_CONFIG, empty_digest, 2_i64),
        layers: [Awsm::Oci::Descriptor.new("application/vnd.oci.image.layer.v1.tar+gzip", empty_digest, 2_i64)],
      )
      registry.put_raw_manifest("awsm-cr/non-wasm", "latest", Awsm::Oci::MediaType::OCI_MANIFEST, manifest.to_json.to_slice)

      expect_raises(Awsm::Oci::UnsupportedMediaTypeError) do
        client.pull("#{registry.host}/awsm-cr/non-wasm:latest")
      end
    ensure
      registry.close
    end
  end

  it "supports concurrent multi-threaded pulls with shared Bearer TokenCache" do
    registry = MockOciRegistry.new(
      require_bearer_auth: true,
      expected_username: "mt-user",
      expected_password: "mt-pass",
    )
    begin
      auth = Awsm::Oci::BasicAuth.new("mt-user", "mt-pass")
      client = Awsm::Oci::Client.new(auth: auth, plain_http: true)
      ref = "#{registry.host}/awsm-cr/concurrent:v1"
      client.push(ref, SAMPLE_WASM_COMPONENT, component: true)

      worker_count = 16
      channel = Channel(Awsm::Oci::PullResult | Exception).new(worker_count)

      worker_count.times do
        spawn do
          begin
            channel.send(client.pull(ref))
          rescue ex
            channel.send(ex)
          end
        end
      end

      worker_count.times do
        res = channel.receive
        case res
        when Exception
          fail("Concurrent pull failed: #{res.message}")
        when Awsm::Oci::PullResult
          res.bytes.should eq(SAMPLE_WASM_COMPONENT)
          res.component?.should be_true
        end
      end
    ensure
      registry.close
    end
  end
end
