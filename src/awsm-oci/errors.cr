module Awsm::Oci
  # Base exception class for all `Awsm::Oci` errors.
  #
  # ```
  # begin
  #   client.pull("ghcr.io/awsm-cr/missing:latest")
  # rescue ex : Awsm::Oci::Error
  #   STDERR.puts "OCI error: #{ex.message}"
  # end
  # ```
  class Error < Exception
  end

  # Raised when an OCI image reference string cannot be parsed or fails
  # OCI Distribution Spec grammar validation.
  #
  # ```
  # begin
  #   Awsm::Oci::Reference.parse("INVALID::REF")
  # rescue ex : Awsm::Oci::InvalidReferenceError
  #   puts ex.message
  # end
  # ```
  class InvalidReferenceError < Error
  end

  # Raised when registry authentication fails (e.g., invalid credentials,
  # missing token in challenge response, or HTTP 401/403 after retry).
  #
  # ```
  # begin
  #   client.pull("ghcr.io/private/repo:v1")
  # rescue ex : Awsm::Oci::AuthenticationError
  #   puts "Auth failed: #{ex.message}"
  # end
  # ```
  class AuthenticationError < Error
  end

  # Raised when a requested repository, manifest, tag, or blob is not found
  # on the registry (HTTP 404).
  #
  # ```
  # begin
  #   client.fetch_manifest("localhost:5000/ns/missing:v1")
  # rescue ex : Awsm::Oci::NotFoundError
  #   puts "Not found: #{ex.message}"
  # end
  # ```
  class NotFoundError < Error
  end

  # Raised when a downloaded blob's computed SHA-256 digest does not match
  # the expected digest declared in the manifest descriptor.
  #
  # ```
  # begin
  #   client.pull("localhost:5000/ns/tampered:v1")
  # rescue ex : Awsm::Oci::DigestMismatchError
  #   puts "Expected #{ex.expected}, got #{ex.actual}"
  # end
  # ```
  class DigestMismatchError < Error
    # The digest expected by the manifest descriptor or caller.
    getter expected : String

    # The actual digest computed over the received bytes.
    getter actual : String

    # Creates a new `DigestMismatchError` recording the *expected* and *actual* digests.
    #
    # ```
    # ex = Awsm::Oci::DigestMismatchError.new("sha256:aaa...", "sha256:bbb...")
    # ex.expected # => "sha256:aaa..."
    # ```
    def initialize(@expected : String, @actual : String, message : String? = nil)
      super(message || "Digest mismatch: expected #{@expected}, got #{@actual}")
    end
  end

  # Represents a single structured error item returned by an OCI registry in an
  # error response envelope (`{"errors": [{"code": ..., "message": ...}]}`).
  #
  # ```
  # entry = Awsm::Oci::RegistryErrorEntry.from_json(%({"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}))
  # entry.code # => "MANIFEST_UNKNOWN"
  # ```
  struct RegistryErrorEntry
    include JSON::Serializable

    # OCI error code string (e.g. `"MANIFEST_UNKNOWN"`, `"BLOB_UNKNOWN"`).
    getter code : String

    # Human-readable error message from the registry.
    getter message : String?

    # Optional structured detail payload from the registry.
    getter detail : JSON::Any?

    # Creates a new `RegistryErrorEntry`.
    #
    # ```
    # entry = Awsm::Oci::RegistryErrorEntry.new(code: "NAME_UNKNOWN", message: "repository not found")
    # ```
    def initialize(@code : String, @message : String? = nil, @detail : JSON::Any? = nil)
    end
  end

  # :nodoc:
  private struct RegistryErrorEnvelope
    include JSON::Serializable

    getter errors : Array(RegistryErrorEntry)?
  end

  # Raised when an OCI registry returns an unexpected HTTP error response.
  #
  # ```
  # begin
  #   client.push("localhost:5000/ns/app:v1", bytes)
  # rescue ex : Awsm::Oci::RegistryError
  #   puts "HTTP #{ex.status_code}: #{ex.message}"
  # end
  # ```
  class RegistryError < Error
    # HTTP status code returned by the registry.
    getter status_code : Int32

    # Raw response body returned by the registry, if any.
    getter response_body : String?

    # Parsed OCI structured error entries, if the response was valid OCI error JSON.
    getter errors : Array(RegistryErrorEntry)

    # Creates a new `RegistryError` from the HTTP *status_code* and optional *response_body*.
    #
    # ```
    # ex = Awsm::Oci::RegistryError.new(500, "internal server error")
    # ex.status_code # => 500
    # ```
    def initialize(@status_code : Int32, @response_body : String? = nil, message : String? = nil)
      @errors = RegistryError.parse_errors(@response_body)
      msg = message || RegistryError.format_message(@status_code, @errors, @response_body)
      super(msg)
    end

    # :nodoc:
    protected def self.parse_errors(body : String?) : Array(RegistryErrorEntry)
      return [] of RegistryErrorEntry unless body && !body.empty?
      envelope = RegistryErrorEnvelope.from_json(body)
      envelope.errors || [] of RegistryErrorEntry
    rescue JSON::ParseException
      [] of RegistryErrorEntry
    end

    # :nodoc:
    protected def self.format_message(status_code : Int32, errors : Array(RegistryErrorEntry), body : String?) : String
      if !errors.empty?
        summary = errors.map { |e| e.message ? "#{e.code}: #{e.message}" : e.code }.join("; ")
        "Registry returned HTTP #{status_code} (#{summary})"
      elsif body && !body.empty?
        "Registry returned HTTP #{status_code}: #{body.strip}"
      else
        "Registry returned HTTP #{status_code}"
      end
    end
  end

  # Raised when a manifest does not contain a recognizable WebAssembly module
  # or component layer.
  #
  # ```
  # begin
  #   client.pull("ghcr.io/some/non-wasm-image:latest")
  # rescue ex : Awsm::Oci::UnsupportedMediaTypeError
  #   puts ex.message
  # end
  # ```
  class UnsupportedMediaTypeError < Error
  end
end
