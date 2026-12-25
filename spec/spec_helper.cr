require "spec"

# `crystal spec -Dmt` spreads the fibers of the specs over several threads.
{% if flag?(:mt) %}
  Fiber::ExecutionContext.default.resize(4)
{% end %}

require "http/server"
require "../src/awsm-oci"
require "./support/*"

include Awsm::Oci

# `Reference` alone is Crystal's own class at the top level.
alias ImageReference = Awsm::Oci::Reference

WASM_MODULE = Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]

# (component
#   (import "a:b/c@1.0.0" (instance))
#   (import "r" (type (sub resource)))
#   (export "again" (instance 0)))
WASM_COMPONENT = Bytes[
  0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00,
  0x07, 0x03, 0x01, 0x42, 0x00,
  0x0a, 0x15, 0x02,
  0x00, 0x0b, 0x61, 0x3a, 0x62, 0x2f, 0x63, 0x40, 0x31, 0x2e, 0x30, 0x2e, 0x30, 0x05, 0x00,
  0x00, 0x01, 0x72, 0x03, 0x01,
  0x0b, 0x0b, 0x01, 0x00, 0x05, 0x61, 0x67, 0x61, 0x69, 0x6e, 0x05, 0x00, 0x00,
]

def basic(user = "user", password = "secret") : BasicCredential
  BasicCredential.new(user, password)
end

# Client that talks plain HTTP to *servers*, with *credential* for the first.
def client_for(*servers : TestServer, credential : Credential? = nil, **options) : Client
  credentials = credential ? StaticCredentials.new({servers[0].host => credential}) : StaticCredentials.none
  Client.new(**options, credentials: credentials, plain_http: servers.map(&.host).to_a)
end
