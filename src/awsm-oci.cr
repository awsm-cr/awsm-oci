require "base64"
require "digest/sha256"
require "http/client"
require "json"
require "sync"
require "uri"

require "./awsm-oci/errors"
require "./awsm-oci/media_type"
require "./awsm-oci/reference"
require "./awsm-oci/manifest"
require "./awsm-oci/auth"
require "./awsm-oci/client"

# Root namespace for the `awsm` pure-Crystal WebAssembly toolkit.
module Awsm
end

# Pure-Crystal OCI Distribution Spec v1.1 client for WebAssembly modules and
# components.
#
# `Awsm::Oci` implements image reference parsing, CNCF WebAssembly OCI media
# types and manifest models, automatic RFC 6750 Bearer token authentication
# with thread-safe caching, and SHA-256-verified blob push and pull operations.
#
# ```
# require "awsm-oci"
#
# client = Awsm::Oci::Client.new
# result = client.pull("ghcr.io/awsm-cr/hello:v1.0.0")
# puts "Pulled #{result.bytes.size} bytes (#{result.digest})"
# ```
module Awsm::Oci
  # Current semantic version of the `awsm-oci` shard.
  VERSION = "0.1.0"

  # Computes the OCI-formatted SHA-256 digest (`"sha256:<hex>"`) of *bytes*.
  #
  # ```
  # digest = Awsm::Oci.sha256_digest("hello".to_slice)
  # digest # => "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
  # ```
  def self.sha256_digest(bytes : Bytes) : String
    "sha256:#{Digest::SHA256.hexdigest(bytes)}"
  end
end
