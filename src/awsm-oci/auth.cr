module Awsm::Oci
  # Base type for OCI registry authentication strategies.
  #
  # Concrete implementations include `AnonymousAuth`, `BasicAuth`, and `BearerAuth`.
  #
  # ```
  # auth : Awsm::Oci::Auth = Awsm::Oci::BasicAuth.new("user", "token")
  # client = Awsm::Oci::Client.new(auth: auth)
  # ```
  abstract struct Auth
    # Returns the HTTP `Authorization` header value for this credential, or
    # `nil` when no static authorization header should be sent.
    #
    # ```
    # Awsm::Oci::AnonymousAuth.new.header_value # => nil
    # ```
    abstract def header_value : String?
  end

  # Unauthenticated (anonymous) registry access.
  #
  # Public registries such as Docker Hub and `ghcr.io` still perform an
  # anonymous Bearer token exchange when `AnonymousAuth` is used.
  #
  # ```
  # client = Awsm::Oci::Client.new(auth: Awsm::Oci::AnonymousAuth.new)
  # ```
  struct AnonymousAuth < Auth
    # Always returns `nil` (no static credentials).
    #
    # ```
    # Awsm::Oci::AnonymousAuth.new.header_value # => nil
    # ```
    def header_value : String?
      nil
    end
  end

  # HTTP Basic authentication credentials (`username` and `password` or personal
  # access token).
  #
  # When a registry uses Bearer token authentication, `Client` automatically
  # presents these `BasicAuth` credentials to the token server's `realm` endpoint
  # during the 401 challenge-response flow.
  #
  # ```
  # auth = Awsm::Oci::BasicAuth.new("octocat", "ghp_secret")
  # auth.header_value # => "Basic b2N0b2NhdDpnaHBfc2VjcmV0"
  # ```
  struct BasicAuth < Auth
    # Registry username.
    getter username : String

    # Registry password or personal access token.
    getter password : String

    # Creates a new `BasicAuth` credential pair.
    #
    # ```
    # auth = Awsm::Oci::BasicAuth.new("user", "pass")
    # ```
    def initialize(@username : String, @password : String)
    end

    # Returns the RFC 7617 `Basic <base64>` `Authorization` header value.
    #
    # ```
    # Awsm::Oci::BasicAuth.new("user", "pass").header_value # => "Basic dXNlcjpwYXNz"
    # ```
    def header_value : String?
      encoded = Base64.strict_encode("#{@username}:#{@password}")
      "Basic #{encoded}"
    end
  end

  # Static pre-fetched Bearer token authentication.
  #
  # ```
  # auth = Awsm::Oci::BearerAuth.new("eyJhbGciOi...")
  # auth.header_value # => "Bearer eyJhbGciOi..."
  # ```
  struct BearerAuth < Auth
    # Raw Bearer token string.
    getter token : String

    # Creates a new `BearerAuth` with *token*.
    #
    # ```
    # auth = Awsm::Oci::BearerAuth.new("my-token")
    # ```
    def initialize(@token : String)
    end

    # Returns the RFC 6750 `Bearer <token>` `Authorization` header value.
    #
    # ```
    # Awsm::Oci::BearerAuth.new("tok").header_value # => "Bearer tok"
    # ```
    def header_value : String?
      "Bearer #{@token}"
    end
  end

  # Parsed representation of an HTTP `WWW-Authenticate` challenge header
  # (RFC 6750 / Docker Registry Token Authentication).
  #
  # ```
  # header = %(Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:awsm-cr/hello:pull")
  # challenge = Awsm::Oci::Challenge.parse(header).not_nil!
  # challenge.scheme  # => "Bearer"
  # challenge.realm   # => "https://ghcr.io/token"
  # challenge.service # => "ghcr.io"
  # challenge.scope   # => "repository:awsm-cr/hello:pull"
  # ```
  struct Challenge
    # Authentication scheme (e.g. `"Bearer"` or `"Basic"`).
    getter scheme : String

    # All parsed challenge parameters keyed by lowercase parameter name.
    getter params : Hash(String, String)

    # Creates a new `Challenge` with *scheme* and *params*.
    #
    # ```
    # c = Awsm::Oci::Challenge.new("Bearer", {"realm" => "https://auth.example.com/token"})
    # c.realm # => "https://auth.example.com/token"
    # ```
    def initialize(@scheme : String, @params : Hash(String, String) = {} of String => String)
    end

    # Returns the `"realm"` parameter, if present.
    #
    # ```
    # challenge.realm # => "https://ghcr.io/token"
    # ```
    def realm : String?
      @params["realm"]?
    end

    # Returns the `"service"` parameter, if present.
    #
    # ```
    # challenge.service # => "ghcr.io"
    # ```
    def service : String?
      @params["service"]?
    end

    # Returns the `"scope"` parameter, if present.
    #
    # ```
    # challenge.scope # => "repository:awsm-cr/hello:pull"
    # ```
    def scope : String?
      @params["scope"]?
    end

    # Returns `true` if this challenge uses the Bearer scheme (case-insensitive).
    #
    # ```
    # challenge.bearer? # => true
    # ```
    def bearer? : Bool
      @scheme.compare("Bearer", case_insensitive: true) == 0
    end

    # Returns `true` if this challenge uses the Basic scheme (case-insensitive).
    #
    # ```
    # challenge.basic? # => false
    # ```
    def basic? : Bool
      @scheme.compare("Basic", case_insensitive: true) == 0
    end

    # Parses a `WWW-Authenticate` header string into a `Challenge`, or returns
    # `nil` if the header is empty or malformed.
    #
    # Supports both quoted parameter values (with backslash escapes) and
    # unquoted token values.
    #
    # ```
    # c = Awsm::Oci::Challenge.parse(%(Bearer realm="https://auth.docker.io/token",service="registry.docker.io"))
    # c.try(&.service) # => "registry.docker.io"
    # ```
    def self.parse(header : String) : Challenge?
      trimmed = header.strip
      return nil if trimmed.empty?

      space_idx = trimmed.index(' ')
      if space_idx.nil?
        return new(trimmed, {} of String => String)
      end

      scheme = trimmed[0...space_idx]
      rest = trimmed[(space_idx + 1)..]
      params = parse_params(rest)
      new(scheme, params)
    end

    private def self.parse_params(input : String) : Hash(String, String)
      params = {} of String => String
      i = 0
      len = input.bytesize

      while i < len
        # Skip whitespace and commas
        while i < len && (input.byte_at(i) == ' '.ord || input.byte_at(i) == '\t'.ord || input.byte_at(i) == ','.ord)
          i += 1
        end
        break if i >= len

        # Read key up to '='
        key_start = i
        while i < len && input.byte_at(i) != '='.ord && input.byte_at(i) != ','.ord
          i += 1
        end
        break if i >= len || input.byte_at(i) != '='.ord

        key = input.byte_slice(key_start, i - key_start).strip.downcase
        i += 1 # skip '='

        # Skip optional whitespace before value
        while i < len && (input.byte_at(i) == ' '.ord || input.byte_at(i) == '\t'.ord)
          i += 1
        end
        break if i >= len

        if input.byte_at(i) == '"'.ord
          i += 1 # skip opening quote
          val = String.build do |io|
            while i < len
              ch = input.byte_at(i)
              if ch == '\\'.ord && i + 1 < len
                i += 1
                io.write_byte(input.byte_at(i))
              elsif ch == '"'.ord
                i += 1 # skip closing quote
                break
              else
                io.write_byte(ch)
              end
              i += 1
            end
          end
          params[key] = val unless key.empty?
        else
          val_start = i
          while i < len && input.byte_at(i) != ','.ord
            i += 1
          end
          val = input.byte_slice(val_start, i - val_start).strip
          params[key] = val unless key.empty?
        end
      end

      params
    end
  end

  # Thread-safe Bearer token cache keyed by `(registry, scope)` and protected
  # by `Sync::RWLock` (multi-threading `-Dmt` safe).
  #
  # ```
  # cache = Awsm::Oci::TokenCache.new
  # cache.set("ghcr.io", "repository:awsm-cr/hello:pull", "tok_123", expires_in: 300)
  # cache.get("ghcr.io", "repository:awsm-cr/hello:pull") # => "tok_123"
  # ```
  class TokenCache
    # :nodoc:
    private record Entry, token : String, expires_at : Time

    # Default token lifetime in seconds when the token server omits `expires_in`.
    DEFAULT_TTL_SECONDS = 300_i64

    # Safety margin in seconds subtracted from token expiration to avoid using
    # tokens that are about to expire in flight.
    EXPIRY_SKEW_SECONDS = 30_i64

    # Creates an empty `TokenCache`.
    #
    # ```
    # cache = Awsm::Oci::TokenCache.new
    # ```
    def initialize
      @lock = Sync::RWLock.new
      @entries = {} of {String, String} => Entry
    end

    # Returns the cached non-expired Bearer token for *(registry, scope)*, or
    # `nil` if no valid entry exists.
    #
    # ```
    # token = cache.get("ghcr.io", "repository:awsm-cr/hello:pull")
    # ```
    def get(registry : String, scope : String) : String?
      now = Time.utc
      @lock.read do
        if entry = @entries[{registry, scope}]?
          return entry.token if entry.expires_at > now
        end
      end
      nil
    end

    # Stores *token* for *(registry, scope)* with a lifetime of *expires_in* seconds.
    #
    # ```
    # cache.set("ghcr.io", "repository:awsm-cr/hello:pull", "secret", expires_in: 600)
    # ```
    def set(registry : String, scope : String, token : String, expires_in : Int64 = DEFAULT_TTL_SECONDS) : Nil
      effective_ttl = expires_in > EXPIRY_SKEW_SECONDS ? expires_in - EXPIRY_SKEW_SECONDS : expires_in
      effective_ttl = 1_i64 if effective_ttl < 1_i64
      expires_at = Time.utc + effective_ttl.seconds
      @lock.write do
        @entries[{registry, scope}] = Entry.new(token, expires_at)
      end
    end

    # Removes any cached token for *(registry, scope)*.
    #
    # ```
    # cache.delete("ghcr.io", "repository:awsm-cr/hello:pull")
    # ```
    def delete(registry : String, scope : String) : Nil
      @lock.write do
        @entries.delete({registry, scope})
      end
    end

    # Removes all cached tokens.
    #
    # ```
    # cache.clear
    # ```
    def clear : Nil
      @lock.write do
        @entries.clear
      end
    end
  end

  # :nodoc:
  private struct TokenResponse
    include JSON::Serializable

    getter token : String?
    getter access_token : String?
    getter expires_in : Int64?

    def resolved_token : String?
      @token || @access_token
    end
  end
end
