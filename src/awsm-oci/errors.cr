module Awsm::Oci
  # Base class of every error raised by `Awsm::Oci`.
  class Error < Awsm::Error::Base
  end

  # Raised when an image reference does not follow the OCI grammar.
  class InvalidReferenceError < Error
  end

  # Raised when a digest is malformed or uses an unsupported algorithm.
  # Only `sha256` and `sha512` are accepted, because content addressed by
  # anything else could not be verified.
  class InvalidDigestError < Error
  end

  # Raised when content does not hash to, or have the size of, the descriptor
  # or pinned reference it was requested by.
  class DigestMismatchError < Error
    # What the reference or descriptor promised.
    getter expected : String

    # What was received.
    getter actual : String

    def initialize(@expected : String, @actual : String)
      super("Content mismatch: expected #{@expected}, got #{@actual}")
    end
  end

  # Raised when the registry's reply is larger than `Limits` allows.
  class LimitExceededError < Error
  end

  # Raised when a request could not be completed: connection failures,
  # timeouts, malformed HTTP.
  class TransportError < Error
  end

  # Raised when a registry replies with something the distribution
  # specification forbids, or that would be unsafe to act on (such as a
  # redirect from HTTPS to plain HTTP).
  class ProtocolError < Error
  end

  # Raised when the registry refuses the configured credentials (or their
  # absence), or its authentication challenge cannot be answered.
  class AuthenticationError < Error
  end

  # Raised when credentials cannot be loaded, for instance because the Docker
  # configuration delegates them to an external credential helper.
  class CredentialsError < Error
  end

  # Raised when an artifact is not a WebAssembly artifact this client
  # understands.
  class UnsupportedArtifactError < Error
  end

  # One entry of the error envelope defined by the distribution specification.
  struct RegistryErrorEntry
    include JSON::Serializable

    # Error code, such as `MANIFEST_UNKNOWN`.
    getter code : String

    # Human-readable message.
    getter message : String?

    def initialize(@code : String, @message : String? = nil)
    end
  end

  # Raised when the registry answers with an unexpected HTTP status.
  class RegistryError < Error
    # HTTP status code.
    getter status_code : Int32

    # Structured errors, empty if the body was not an OCI error envelope.
    getter errors : Array(RegistryErrorEntry)

    def initialize(@status_code : Int32, body : String = "")
      @errors = RegistryError.parse(body)
      detail = @errors.map { |entry| "#{entry.code}: #{entry.message}" }.join("; ").presence || body
      # The text is attacker-controlled and tends to be printed to terminals.
      detail = detail.scrub.gsub(/[[:cntrl:]]+/, " ").strip
      detail = "#{detail[0, 500]}..." if detail.size > 500
      super(detail.empty? ? "Registry returned HTTP #{@status_code}" : "Registry returned HTTP #{@status_code}: #{detail}")
    end

    # :nodoc:
    def self.parse(body : String) : Array(RegistryErrorEntry)
      Envelope.from_json(body).errors
    rescue JSON::ParseException
      [] of RegistryErrorEntry
    end

    private struct Envelope
      include JSON::Serializable
      getter errors : Array(RegistryErrorEntry)
    end
  end

  # Raised when a repository, manifest or blob does not exist (HTTP 404).
  class NotFoundError < RegistryError
  end
end
