module Awsm::Oci
  # :nodoc:
  #
  # Turns credentials into `Authorization` headers for one registry.
  #
  # Callers must only use the result on requests to the origin it was issued
  # for, and must only pass challenges received from that origin: a challenge
  # names the server that credentials are sent to.
  class Authenticator
    private struct TokenResponse
      include JSON::Serializable
      getter token : String?
      getter access_token : String?
      getter expires_in : Int64?
    end

    def initialize(@credentials : Credentials, @transport : Transport, @limits : Limits)
      @cache = TokenCache.new
      @basic_origins = Set(Origin).new
      @lock = Sync::RWLock.new
    end

    # Header to send up front, or `nil` to wait for a challenge.
    def initial(target : Target) : String?
      if token = @cache.get(target.origin, target.scope)
        return token.authorization
      end
      credential = credential(target)
      case credential
      when BearerToken     then credential.authorization
      when BasicCredential then credential.authorization if @lock.read { @basic_origins.includes?(target.origin) }
      end
    end

    # Header answering *challenges*, given that a request with *rejected* (the
    # header sent before, if any) was refused.
    # Raises `AuthenticationError` if there is no answer.
    def answer(target : Target, challenges : Array(Challenge), rejected : String?, deadline : Deadline) : String
      if stale = @cache.get(target.origin, target.scope)
        # Another fiber may have refreshed the token in the meantime.
        return stale.authorization unless stale.authorization == rejected
        @cache.delete(target.origin, target.scope, stale)
      end

      credential = credential(target)
      if credential.is_a?(BearerToken)
        raise AuthenticationError.new("#{target.registry} rejected the configured bearer token")
      elsif challenge = challenges.find(&.scheme.== "bearer")
        fetch_token(target, challenge, credential, deadline).authorization
      elsif credential.is_a?(BasicCredential) && challenges.any?(&.scheme.== "basic")
        @lock.write { @basic_origins << target.origin }
        credential.authorization
      else
        raise AuthenticationError.new("#{target.registry} requires authentication")
      end
    end

    private def credential(target : Target) : Credential?
      @credentials.find(target.registry, target.repository)
    end

    private def fetch_token(target : Target, challenge : Challenge, credential : BasicCredential | RefreshToken | Nil, deadline : Deadline) : BearerToken
      realm = challenge.params["realm"]? || raise AuthenticationError.new("Bearer challenge from #{target.registry} has no realm")
      address = Address.parse(realm)
      if target.origin.tls? && !address.origin.tls?
        raise ProtocolError.new("Refusing to authenticate over plain HTTP at #{address.origin}")
      end

      # The scope is ours, not the challenge's: a registry has no business
      # choosing which repositories its token is good for.
      params = URI::Params.new
      challenge.params["service"]?.try { |service| params["service"] = service }
      params["scope"] = target.scope unless target.scope.empty?

      headers = HTTP::Headers{"Accept" => "application/json"}
      method, body = "GET", nil
      if credential.is_a?(RefreshToken)
        params["grant_type"] = "refresh_token"
        params["client_id"] = "awsm-oci"
        params["refresh_token"] = credential.token
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        method, body = "POST", params.to_s.to_slice
      else
        headers["Authorization"] = credential.authorization if credential
        address = address.with_query(params)
      end

      response = request_token(address, method, headers, body, deadline)
      text = response.token.presence || response.access_token.presence
      unless text && BearerToken.valid?(text)
        raise AuthenticationError.new("Token server #{address.origin} did not return a usable token")
      end
      token = BearerToken.new(text)
      @cache.set(target.origin, target.scope, token, response.expires_in)
      token
    end

    # Redirects are not followed: they would carry credentials elsewhere.
    private def request_token(address : Address, method : String, headers : HTTP::Headers, body : Bytes?, deadline : Deadline) : TokenResponse
      json = @transport.exchange(address, method, headers, body, deadline) do |response|
        unless response.status_code == 200
          raise AuthenticationError.new("Token server #{address.origin} returned HTTP #{response.status_code}")
        end
        Body.read(response, @limits.token_size)
      end
      TokenResponse.from_json(String.new(json))
    rescue ex : JSON::ParseException
      raise AuthenticationError.new("Token server #{address.origin} returned malformed JSON")
    end
  end
end
