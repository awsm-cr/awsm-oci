require "./spec_helper"

describe Awsm::Oci::Reference do
  describe ".parse" do
    it "parses registry, repository, and tag" do
      ref = Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1.0.0")
      ref.registry.should eq("ghcr.io")
      ref.repository.should eq("awsm-cr/hello")
      ref.tag.should eq("v1.0.0")
      ref.digest.should be_nil
      ref.reference.should eq("v1.0.0")
      ref.to_s.should eq("ghcr.io/awsm-cr/hello:v1.0.0")
    end

    it "parses localhost with port and tag" do
      ref = Awsm::Oci::Reference.parse("localhost:5000/my/app:latest")
      ref.registry.should eq("localhost:5000")
      ref.repository.should eq("my/app")
      ref.tag.should eq("latest")
      ref.digest.should be_nil
      ref.reference.should eq("latest")
      ref.to_s.should eq("localhost:5000/my/app:latest")
    end

    it "parses registry with port and digest" do
      digest = "sha256:" + ("a" * 64)
      ref = Awsm::Oci::Reference.parse("registry.example.com:8443/ns/pkg@#{digest}")
      ref.registry.should eq("registry.example.com:8443")
      ref.repository.should eq("ns/pkg")
      ref.tag.should be_nil
      ref.digest.should eq(digest)
      ref.reference.should eq(digest)
      ref.to_s.should eq("registry.example.com:8443/ns/pkg@#{digest}")
    end

    it "parses reference with both tag and digest and prefers digest for #reference" do
      digest = "sha256:" + ("0123456789abcdef" * 4)
      ref = Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello:v1.0.0@#{digest}")
      ref.tag.should eq("v1.0.0")
      ref.digest.should eq(digest)
      ref.reference.should eq(digest)
      ref.to_s.should eq("ghcr.io/awsm-cr/hello:v1.0.0@#{digest}")
    end

    it "applies implicit :latest tag when omitted" do
      ref = Awsm::Oci::Reference.parse("ghcr.io/awsm-cr/hello")
      ref.registry.should eq("ghcr.io")
      ref.repository.should eq("awsm-cr/hello")
      ref.tag.should eq("latest")
      ref.reference.should eq("latest")
    end

    it "normalizes implicit Docker Hub registry and library/ prefix by default" do
      ref = Awsm::Oci::Reference.parse("hello")
      ref.registry.should eq("registry-1.docker.io")
      ref.repository.should eq("library/hello")
      ref.tag.should eq("latest")

      ref2 = Awsm::Oci::Reference.parse("docker.io/alpine:3.20")
      ref2.registry.should eq("registry-1.docker.io")
      ref2.repository.should eq("library/alpine")
      ref2.tag.should eq("3.20")

      ref3 = Awsm::Oci::Reference.parse("myorg/mywasm:v2")
      ref3.registry.should eq("registry-1.docker.io")
      ref3.repository.should eq("myorg/mywasm")
      ref3.tag.should eq("v2")
    end

    it "allows disabling Docker Hub normalization" do
      ref = Awsm::Oci::Reference.parse("hello", normalize_docker_hub: false)
      ref.registry.should eq("registry-1.docker.io")
      ref.repository.should eq("hello")
    end

    it "raises InvalidReferenceError on malformed inputs" do
      invalid_refs = [
        "",
        "   ",
        "https://ghcr.io/awsm-cr/hello:v1",
        "ghcr.io/AWSM/Hello:v1",
        "ghcr.io/awsm-cr/hello:",
        "ghcr.io/awsm-cr/hello@",
        "ghcr.io/awsm-cr/hello@sha256:short",
        "ghcr.io/awsm-cr/hello@notadigest",
        "ghcr.io/awsm-cr/hello:bad tag",
        "localhost:99999/ns/app:v1",
        "ghcr.io/",
      ]

      invalid_refs.each do |raw|
        expect_raises(Awsm::Oci::InvalidReferenceError) do
          Awsm::Oci::Reference.parse(raw)
        end
      end
    end
  end
end
