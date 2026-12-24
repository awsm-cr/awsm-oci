require "./spec_helper"

private def challenges(*values : String)
  Awsm::Oci::Challenge.parse_all(values.to_a).map { |challenge| {challenge.scheme, challenge.params} }
end

private def next_page(link : String) : String?
  response = HTTP::Client::Response.new(200, headers: HTTP::Headers{"Link" => link})
  Awsm::Oci::Pagination.next_page(response, Awsm::Oci::Address.parse("http://reg/v2/a/tags/list")).try(&.request_target)
end

describe Awsm::Oci::Challenge do
  it "parses single, multiple and combined challenges" do
    none = {} of String => String
    challenges(%(Bearer realm="https://x/t",service="a, b=\\"c\\"",scope="r:p:pull,push")).should eq [
      {"bearer", {"realm" => "https://x/t", "service" => %(a, b="c"), "scope" => "r:p:pull,push"}},
    ]
    challenges(%(BASIC realm=x, Bearer Realm = "y" , a=b)).should eq [{"basic", {"realm" => "x"}}, {"bearer", {"realm" => "y", "a" => "b"}}]
    challenges("Negotiate", "Basic").should eq [{"negotiate", none}, {"basic", none}]
    challenges("Negotiate, Basic realm=\"a\"").should eq [{"negotiate", none}, {"basic", {"realm" => "a"}}]
  end

  it "survives garbage" do
    {"", "   ", ",,,", "=", %(Bearer realm="unterminated), "Bearer \xff", %(Bearer realm="#{"\\" * 10_001}), "a" * 16_000, "a," * 8_000}.each do |value|
      challenges(value).each { |(_, params)| params.should be_empty }
    end
  end
end

describe Awsm::Oci::Pagination do
  it "finds the next page" do
    next_page(%(</v2/a/tags/list?last=b&n=1>; rel="next")).should eq "/v2/a/tags/list?last=b&n=1"
    next_page(%(<?last=b>;rel=next)).should eq "/v2/a/tags/list?last=b"
    next_page(%(</x>; rel="prev", </y>; title="a, <b>"; rel="last next")).should eq "/y"
    next_page(%(</x>; rel="prev")).should be_nil
    next_page(%(</x>; rel="nextish")).should be_nil
    next_page("garbage").should be_nil
  end
end

describe Awsm::Oci::TokenCache do
  it "keeps tokens by origin and scope for a bounded time" do
    cache = Awsm::Oci::TokenCache.new
    one = Awsm::Oci::Address.parse("https://a/").origin
    two = Awsm::Oci::Address.parse("https://a:444/").origin
    token, other = BearerToken.new("t"), BearerToken.new("u")
    cache.set(one, "s", token, Int64::MAX)
    cache.get(one, "s").should eq token
    cache.get(one, "other").should be_nil
    cache.get(two, "s").should be_nil
    cache.delete(one, "s", other)
    cache.get(one, "s").should eq token
    cache.delete(one, "s", token)
    cache.get(one, "s").should be_nil
    {0_i64, -1_i64, Int64::MIN, 5_i64}.each do |lifetime|
      cache.set(one, "s", token, lifetime)
      cache.get(one, "s").should be_nil
    end
  end
end

describe WasmBinary do
  it "recognizes modules and components" do
    WasmBinary.new(WASM_MODULE).component?.should be_false
    WasmBinary.new(WASM_COMPONENT).component?.should be_true
    expect_raises(UnsupportedArtifactError) { WasmBinary.new(WASM_MODULE).summary }
    [Bytes.empty, WASM_MODULE[0, 7], Bytes.new(8), Bytes[0, 0x61, 0x73, 0x6d, 2, 0, 0, 0]].each do |bytes|
      expect_raises(UnsupportedArtifactError) { WasmBinary.new(bytes) }
    end
  end

  it "raises typed errors for truncated or corrupted components" do
    (8...WASM_COMPONENT.size).each do |size|
      WasmBinary.new(WASM_COMPONENT[0, size]).summary
    rescue UnsupportedArtifactError
    end
    random = Random.new(1)
    2000.times do
      bytes = WASM_COMPONENT.dup
      3.times { bytes[random.rand(8...bytes.size)] = random.rand(UInt8) }
      WasmBinary.new(bytes).summary
    rescue UnsupportedArtifactError
    end
  end
end
