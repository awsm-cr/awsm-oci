# Exercises every client operation against a real registry.
#
#   REGISTRY=localhost:5000 crystal spec integration
#
# Set REGISTRY_USER and REGISTRY_PASSWORD if it requires a login.
require "../spec/spec_helper"

private REGISTRY   = ENV["REGISTRY"]? || abort "REGISTRY must name a disposable registry reachable over plain HTTP"
private CREDENTIAL = ENV["REGISTRY_USER"]?.try { |user| BasicCredential.new(user, ENV["REGISTRY_PASSWORD"]) }
private RUN        = Random::Secure.hex(6)

private def client(**options) : Client
  credentials = (credential = CREDENTIAL) ? StaticCredentials.new({REGISTRY => credential}) : StaticCredentials.none
  Client.new(**options, credentials: credentials, plain_http: [REGISTRY])
end

# Module with a custom section that makes it unique and *size* bytes larger.
private def unique_module(size : Int32) : Bytes
  io = IO::Memory.new
  io.write(WASM_MODULE)
  io.write_byte(0)
  length = size + 5
  4.times { |i| io.write_byte(((length >> (7 * i)) & 0x7f | 0x80).to_u8) }
  io.write_byte((length >> 28).to_u8)
  io << "\u{4}test"
  io.write(Random::Secure.random_bytes(size))
  io.to_slice
end

describe "a real registry" do
  it "is reachable" do
    client.ping(REGISTRY).should be_true
  end

  {nil, 1 << 20}.each do |chunk_size|
    it "round-trips modules#{" in chunks" if chunk_size}" do
      wasm = unique_module(5 << 20)
      ref = "#{REGISTRY}/awsm/#{RUN}/module:#{chunk_size || "whole"}"
      pushed = client(chunk_size: chunk_size).push(ref, wasm)
      pulled = client.pull(ref)
      pulled.bytes.should eq wasm
      pulled.reference.should eq pushed.reference
      client.pull(pushed.reference).bytes.should eq wasm
      client.head(ref).should eq pushed.descriptor
      client.blob_exists?(ref, pushed.manifest.wasm_layer.digest).should be_true
      client.blob_exists?(ref, ContentDigest.of(Random::Secure.random_bytes(8))).should be_false
    end
  end

  it "round-trips components" do
    ref = "#{REGISTRY}/awsm/#{RUN}/component"
    client.push(ref, WASM_COMPONENT)
    pulled = client.pull(ref)
    pulled.component?.should be_true
    client.fetch_config(ref, pulled.manifest).component.should_not be_nil
  end

  it "lists tags over several pages" do
    ref = "#{REGISTRY}/awsm/#{RUN}/tags"
    5.times { |i| client.push("#{ref}:t#{i}", WASM_MODULE) }
    # Not every registry sorts them, although the specification asks for it.
    client.tags(ref, page_size: 2).sort.should eq Array.new(5) { |i| "t#{i}" }
  end

  it "tracks referrers" do
    ref = "#{REGISTRY}/awsm/#{RUN}/referrers"
    subject = client.push("#{ref}:subject", WASM_MODULE)
    client.referrers(subject.reference).should be_empty
    referrer = client.push("#{ref}:referrer", WASM_COMPONENT, subject: subject.descriptor)
    client.referrers(subject.reference).map(&.digest).should eq [referrer.descriptor.digest]
    client.referrers(subject.reference, artifact_type: MediaType::WASM_CONFIG).size.should eq 1
    client.referrers(subject.reference, artifact_type: "application/other").should be_empty
  end

  it "reports what does not exist" do
    client.head("#{REGISTRY}/awsm/#{RUN}/missing").should be_nil
    expect_raises(NotFoundError) { client.pull("#{REGISTRY}/awsm/#{RUN}/missing") }
  end

  if CREDENTIAL
    it "refuses anonymous access" do
      expect_raises(AuthenticationError) { Client.new(plain_http: [REGISTRY]).pull("#{REGISTRY}/awsm/#{RUN}/component") }
    end
  end
end
