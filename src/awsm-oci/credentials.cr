module Awsm::Oci
  # Username and password (or personal access token).
  #
  # Sent to the registry it is configured for, or to the token server that
  # registry names in its authentication challenge.
  struct BasicCredential
    getter username : String
    getter password : String

    # Raises `CredentialsError` if *username* contains a colon, which HTTP
    # Basic authentication cannot represent.
    def initialize(@username : String, @password : String)
      raise CredentialsError.new("Usernames cannot contain ':'") if @username.includes?(':')
    end

    # :nodoc:
    def authorization : String
      "Basic #{Base64.strict_encode("#{username}:#{password}")}"
    end

    # Omits the password.
    def inspect(io : IO) : Nil
      io << "BasicCredential(" << username << ')'
    end
  end

  # OAuth 2 refresh token, exchanged for access tokens at the registry's token
  # server. Docker calls it an identity token.
  struct RefreshToken
    getter token : String

    def initialize(@token : String)
    end

    # Omits the token.
    def inspect(io : IO) : Nil
      io << "RefreshToken"
    end
  end

  # Access token sent to the registry as is.
  struct BearerToken
    getter token : String

    # Raises `CredentialsError` if *token* cannot be sent in a header.
    def initialize(@token : String)
      raise CredentialsError.new("Bearer token contains invalid characters") unless BearerToken.valid?(@token)
    end

    # :nodoc:
    def self.valid?(token : String) : Bool
      !token.empty? && token.each_byte.all? { |byte| 0x21 <= byte <= 0x7e }
    end

    # :nodoc:
    def authorization : String
      "Bearer #{token}"
    end

    # Omits the token.
    def inspect(io : IO) : Nil
      io << "BearerToken"
    end
  end

  # Any way to authenticate to a registry.
  alias Credential = BasicCredential | RefreshToken | BearerToken

  # Source of credentials. Every credential belongs to one registry, so that a
  # client used with several never shows one registry another's secrets.
  abstract class Credentials
    # Returns the credential for *repository* on *registry*, a normalized
    # `Reference#registry`, or `nil` for anonymous access. *repository* is
    # empty for requests that concern the registry as a whole.
    abstract def find(registry : String, repository : String) : Credential?
  end

  # Credentials given in code.
  #
  # ```
  # credentials = Awsm::Oci::StaticCredentials.new({
  #   "ghcr.io" => Awsm::Oci::BasicCredential.new("octocat", "secret"),
  # })
  # client = Awsm::Oci::Client.new(credentials: credentials)
  # ```
  class StaticCredentials < Credentials
    @by_registry : Hash(String, Credential)

    # Raises `InvalidReferenceError` if a key is not a registry host.
    def initialize(by_registry : Hash(String, C)) forall C
      @by_registry = by_registry.to_h { |registry, credential| {Reference.normalize_registry(registry), credential.as(Credential)} }
    end

    # Anonymous access to every registry.
    def self.none : StaticCredentials
      new({} of String => Credential)
    end

    def find(registry : String, repository : String) : Credential?
      @by_registry[registry]?
    end
  end
end
