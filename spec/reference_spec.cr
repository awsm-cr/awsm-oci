require "./spec_helper"

private DIGEST = "sha256:#{"0123456789abcdef" * 4}"

describe ImageReference do
  it "parses and prints every form" do
    {
      "ghcr.io/awsm-cr/hello:v1.0.0"      => {"ghcr.io", "awsm-cr/hello", "v1.0.0", nil},
      "localhost:5000/my/app"             => {"localhost:5000", "my/app", "latest", nil},
      "localhost/app"                     => {"localhost", "app", "latest", nil},
      "LOCALHOST/app"                     => {"localhost", "app", "latest", nil},
      "reg.example:8443/ns/pkg@#{DIGEST}" => {"reg.example:8443", "ns/pkg", nil, DIGEST},
      "ghcr.io/a/b:v1@#{DIGEST}"          => {"ghcr.io", "a/b", "v1", DIGEST},
      "GHCR.io/a/b__c/d--e.f"             => {"ghcr.io", "a/b__c/d--e.f", "latest", nil},
      "[::1]:5000/a/b:t"                  => {"[::1]:5000", "a/b", "t", nil},
      "hello"                             => {"registry-1.docker.io", "library/hello", "latest", nil},
      "docker.io/alpine:3.20"             => {"registry-1.docker.io", "library/alpine", "3.20", nil},
      "index.docker.io/org/x"             => {"registry-1.docker.io", "org/x", "latest", nil},
      "org/app:v2"                        => {"registry-1.docker.io", "org/app", "v2", nil},
    }.each do |raw, (registry, repository, tag, digest)|
      reference = ImageReference.parse(raw)
      reference.registry.should eq registry
      reference.repository.should eq repository
      reference.tag.should eq tag
      reference.digest.try(&.to_s).should eq digest
      reference.identifier.should eq(digest || tag)
      ImageReference.parse(reference.to_s).should eq reference
    end
  end

  it "rejects malformed references" do
    [
      "", " ", "/", "https://ghcr.io/a/b", "ghcr.io/A/b", "ghcr.io/a/b:", "ghcr.io/", "ghcr.io/a//b", "ghcr.io/a/../b",
      "ghcr.io/a/b?x=1", "ghcr.io/a/b#x", "ghcr.io/a/b:t/../x", "ghcr.io/a/b:t?x", "ghcr.io/a/b:t\n", "ghcr.io/a/b\r\nX: y",
      "ghcr.io/a/b:#{"t" * 129}", "ghcr.io/#{"a" * 300}", "user@ghcr.io/a/b", "ghcr.io:0/a", "ghcr.io:65536/a", "ghcr.io:x/a",
      "gh_cr.io/a", "-a.io/a", "a..io/a", "ghcr.io/\u00e9", "ghcr.io/a\xff", "a" * 100_000, "x." + "a-" * 120 + "/b",
      "ghcr.io/a/b@", "ghcr.io/a/b@sha256:short", "ghcr.io/a/b@#{DIGEST.upcase}", "ghcr.io/a/b@#{DIGEST}/x", "ghcr.io/a/b@#{DIGEST}@#{DIGEST}",
    ].each do |raw|
      begin
        parsed = ImageReference.parse(raw)
        fail "accepted #{raw.inspect} as #{parsed}"
      rescue InvalidReferenceError | InvalidDigestError
      end
    end
  end

  it "pins to a digest" do
    digest = ContentDigest.parse(DIGEST)
    ImageReference.parse("ghcr.io/a/b:t").with_digest(digest).to_s.should eq "ghcr.io/a/b:t@#{DIGEST}"
  end
end

describe ContentDigest do
  it "computes both algorithms" do
    ContentDigest.of("hello".to_slice).to_s.should eq "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    ContentDigest.of("abc".to_slice, :sha512).to_s.should eq "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
  end

  it "verifies content" do
    digest = ContentDigest.of("hello".to_slice)
    digest.verify!("hello".to_slice)
    digest.verify!(digest.algorithm.hasher.update("hello"))
    expect_raises(DigestMismatchError) { digest.verify!("hellO".to_slice) }
    error = expect_raises(DigestMismatchError) { digest.verify!(digest.algorithm.hasher) }
    error.expected.should eq digest.to_s
    error.actual.should eq "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  end
end
