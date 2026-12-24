require "./spec_helper"
require "file_utils"

describe StaticCredentials do
  it "matches the normalized registry only" do
    credentials = StaticCredentials.new({"docker.io" => basic, "GHCR.io" => BearerToken.new("t")})
    credentials.find("registry-1.docker.io", "a/b").should eq basic
    credentials.find("ghcr.io", "").should eq BearerToken.new("t")
    credentials.find("ghcr.io:444", "").should be_nil
    credentials.find("evil.ghcr.io", "").should be_nil
    StaticCredentials.none.find("ghcr.io", "").should be_nil
    expect_raises(InvalidReferenceError) { StaticCredentials.new({"https://ghcr.io" => basic}) }
  end
end

describe "credentials" do
  it "reject what cannot be sent and keep secrets out of inspect" do
    expect_raises(CredentialsError) { BasicCredential.new("a:b", "c") }
    ["", "a b", "a\r\nb", "é"].each { |token| expect_raises(CredentialsError) { BearerToken.new(token) } }
    {basic, BearerToken.new("secret"), RefreshToken.new("secret")}.each(&.inspect.should_not(contain("secret")))
  end
end

describe DockerConfig do
  it "reads every way of storing secrets" do
    config = DockerConfig.new({
      auths: {
        "https://index.docker.io/v1/" => {auth: Base64.strict_encode("hub:p:w")},
        "ghcr.io"                     => {username: "u", password: "p"},
        "http://localhost:5000"       => {registrytoken: "tok"},
        "azure.example"               => {auth: Base64.strict_encode("<token>:"), identitytoken: "id"},
        "quay.io"                     => {username: "all", password: "p"},
        "quay.io/team"                => {username: "team", password: "p"},
      },
      HttpHeaders: {"X" => "y"},
    }.to_json)
    config.find("registry-1.docker.io", "library/x").should eq BasicCredential.new("hub", "p:w")
    config.find("ghcr.io", "a/b").should eq BasicCredential.new("u", "p")
    config.find("localhost:5000", "a").should eq BearerToken.new("tok")
    config.find("azure.example", "a").should eq RefreshToken.new("id")
    config.find("quay.io", "team/app").should eq BasicCredential.new("team", "p")
    config.find("quay.io", "teams/app").should eq BasicCredential.new("all", "p")
    config.find("quay.io", "").should eq BasicCredential.new("all", "p")
    config.find("other.example", "a").should be_nil
    config.find("localhost:5001", "a").should be_nil
  end

  it "says so when a credential helper holds the secret" do
    config = DockerConfig.new(%({"auths":{"ghcr.io":{}},"credsStore":"desktop","credHelpers":{"gcr.io":"gcloud"}}))
    expect_raises(CredentialsError, "desktop") { config.find("ghcr.io", "a/b") }
    expect_raises(CredentialsError, "gcloud") { config.find("gcr.io", "a/b") }
    config.find("quay.io", "a/b").should be_nil
  end

  it "rejects malformed files without quoting them" do
    {"", "[]", "{", %({"auths":{"x":{"auth":"%%%"}}}), %({"auths":{"x":{"auth":"#{Base64.strict_encode("nocolon")}"}}}), %({"auths":{"x":{"auth":5}},"hunter2)}.each do |json|
      error = expect_raises(CredentialsError) { DockerConfig.new(json).find("x", "") }
      error.message.to_s.should_not contain "hunter2"
    end
  end

  it "loads a file" do
    directory = File.tempname("awsm-oci")
    Dir.mkdir(directory)
    previous = ENV["DOCKER_CONFIG"]?
    begin
      ENV["DOCKER_CONFIG"] = directory
      DockerConfig.load.find("ghcr.io", "").should be_nil
      File.write(File.join(directory, "config.json"), %({"auths":{"ghcr.io":{"username":"u","password":"p"}}}))
      DockerConfig.load.find("ghcr.io", "").should eq BasicCredential.new("u", "p")
      File.write(File.join(directory, "big"), " " * (DockerConfig::MAX_SIZE + 1))
      expect_raises(CredentialsError, "larger") { DockerConfig.load(File.join(directory, "big")) }
      expect_raises(CredentialsError) { DockerConfig.load(File.join(directory, "missing")) }
    ensure
      previous ? (ENV["DOCKER_CONFIG"] = previous) : ENV.delete("DOCKER_CONFIG")
      FileUtils.rm_rf(directory)
    end
  end
end
