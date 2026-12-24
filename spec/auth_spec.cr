require "./spec_helper"

describe Awsm::Oci::Auth do
  it "generates expected Authorization headers" do
    Awsm::Oci::AnonymousAuth.new.header_value.should be_nil
    Awsm::Oci::BasicAuth.new("alice", "s3cr3t").header_value.should eq("Basic YWxpY2U6czNjcjN0")
    Awsm::Oci::BearerAuth.new("jwt_token").header_value.should eq("Bearer jwt_token")
  end
end

describe Awsm::Oci::Challenge do
  it "parses RFC 6750 Bearer challenges" do
    header = %(Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:awsm-cr/hello:pull")
    challenge = Awsm::Oci::Challenge.parse(header).not_nil!
    challenge.scheme.should eq("Bearer")
    challenge.bearer?.should be_true
    challenge.basic?.should be_false
    challenge.realm.should eq("https://ghcr.io/token")
    challenge.service.should eq("ghcr.io")
    challenge.scope.should eq("repository:awsm-cr/hello:pull")
  end

  it "handles escaped quotes, spaces, and unquoted params" do
    header = %(bearer realm="https://auth.example.com/tok", service=my-registry, scope="repo:a\\"b:pull")
    challenge = Awsm::Oci::Challenge.parse(header).not_nil!
    challenge.bearer?.should be_true
    challenge.realm.should eq("https://auth.example.com/tok")
    challenge.service.should eq("my-registry")
    challenge.scope.should eq(%(repo:a"b:pull))
  end

  it "returns nil for empty headers" do
    Awsm::Oci::Challenge.parse("").should be_nil
    Awsm::Oci::Challenge.parse("   ").should be_nil
  end
end

describe Awsm::Oci::TokenCache do
  it "caches, retrieves, deletes, and clears tokens" do
    cache = Awsm::Oci::TokenCache.new
    cache.get("ghcr.io", "scope1").should be_nil

    cache.set("ghcr.io", "scope1", "tok1", expires_in: 300)
    cache.get("ghcr.io", "scope1").should eq("tok1")
    cache.get("ghcr.io", "scope2").should be_nil

    cache.delete("ghcr.io", "scope1")
    cache.get("ghcr.io", "scope1").should be_nil

    cache.set("ghcr.io", "scope1", "tok1", expires_in: 300)
    cache.set("ghcr.io", "scope2", "tok2", expires_in: 300)
    cache.clear
    cache.get("ghcr.io", "scope1").should be_nil
    cache.get("ghcr.io", "scope2").should be_nil
  end
end
