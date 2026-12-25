require "awsm-ast/awsm/errors"
require "base64"
require "digest/sha256"
require "digest/sha512"
require "http/client"
require "json"
require "openssl"
require "string_scanner"
require "sync"
require "uri"

require "./awsm-oci/errors"
require "./awsm-oci/media_type"
require "./awsm-oci/content_digest"
require "./awsm-oci/limits"
require "./awsm-oci/reference"
require "./awsm-oci/manifest"
require "./awsm-oci/wasm_config"
require "./awsm-oci/wasm_binary"
require "./awsm-oci/credentials"
require "./awsm-oci/docker_config"
require "./awsm-oci/results"
require "./awsm-oci/http/*"
require "./awsm-oci/blob_upload"
require "./awsm-oci/client"
require "./awsm-oci/referrers"

# WebAssembly in pure Crystal, made of the shards at https://github.com/awsm-cr.
module Awsm
end

# Pushes and pulls WebAssembly modules and components to and from OCI
# registries, in the artifact layout defined by the CNCF Wasm working group.
#
# See `Client`.
module Awsm::Oci
  # Version of the shard.
  VERSION = "0.1.0"
end
