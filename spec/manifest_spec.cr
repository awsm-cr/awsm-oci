require "./spec_helper"

describe Awsm::Oci::MediaType do
  it "classifies Wasm layer and config media types" do
    Awsm::Oci::MediaType.wasm_component?(Awsm::Oci::MediaType::WASM_COMPONENT_LAYER).should be_true
    Awsm::Oci::MediaType.wasm_component?(Awsm::Oci::MediaType::WASM_MODULE_LAYER).should be_false

    Awsm::Oci::MediaType.wasm_module?(Awsm::Oci::MediaType::WASM_MODULE_LAYER).should be_true
    Awsm::Oci::MediaType.wasm_module?(Awsm::Oci::MediaType::WASM_GENERIC).should be_true
    Awsm::Oci::MediaType.wasm_module?(Awsm::Oci::MediaType::WASM_COMPONENT_LAYER).should be_false

    Awsm::Oci::MediaType.wasm_layer?(Awsm::Oci::MediaType::WASM_MODULE_LAYER).should be_true
    Awsm::Oci::MediaType.wasm_layer?(Awsm::Oci::MediaType::WASM_COMPONENT_LAYER).should be_true
    Awsm::Oci::MediaType.wasm_layer?("application/octet-stream").should be_false

    Awsm::Oci::MediaType.wasm_config?(Awsm::Oci::MediaType::WASM_CONFIG).should be_true
    Awsm::Oci::MediaType.wasm_config?(Awsm::Oci::MediaType::WASM_CONFIG_V0).should be_true
    Awsm::Oci::MediaType.wasm_config?(Awsm::Oci::MediaType::OCI_EMPTY_CONFIG).should be_false
  end
end

describe Awsm::Oci::Manifest do
  it "round-trips Descriptor, Manifest, and WasmConfig through JSON" do
    layer_digest = Awsm::Oci.sha256_digest(SAMPLE_WASM_COMPONENT)
    config = Awsm::Oci::WasmConfig.new(
      layer_digests: [layer_digest],
      architecture: "wasm",
      os: "wasip2",
      component: Awsm::Oci::WasmComponentMetadata.new(
        exports: ["wasi:http/incoming-handler@0.2.0"],
        imports: ["wasi:io/streams@0.2.0"],
        target: "wasi:http/proxy@0.2.0",
      ),
    )

    config_json = config.to_json
    parsed_config = Awsm::Oci::WasmConfig.from_json(config_json)
    parsed_config.architecture.should eq("wasm")
    parsed_config.os.should eq("wasip2")
    parsed_config.layer_digests.should eq([layer_digest])
    parsed_config.component.not_nil!.target.should eq("wasi:http/proxy@0.2.0")

    manifest = Awsm::Oci::Manifest.new(
      config: Awsm::Oci::Descriptor.new(
        media_type: Awsm::Oci::MediaType::WASM_CONFIG,
        digest: Awsm::Oci.sha256_digest(config_json.to_slice),
        size: config_json.bytesize.to_i64,
      ),
      layers: [
        Awsm::Oci::Descriptor.new(
          media_type: Awsm::Oci::MediaType::WASM_COMPONENT_LAYER,
          digest: layer_digest,
          size: SAMPLE_WASM_COMPONENT.size.to_i64,
        ),
      ],
      annotations: {"org.opencontainers.image.title" => "hello.wasm"},
    )

    parsed_manifest = Awsm::Oci::Manifest.from_json(manifest.to_json)
    parsed_manifest.schema_version.should eq(2)
    parsed_manifest.media_type.should eq(Awsm::Oci::MediaType::OCI_MANIFEST)
    parsed_manifest.component?.should be_true
    parsed_manifest.wasm_layer.not_nil!.digest.should eq(layer_digest)
    parsed_manifest.annotations.should eq({"org.opencontainers.image.title" => "hello.wasm"})
  end
end
