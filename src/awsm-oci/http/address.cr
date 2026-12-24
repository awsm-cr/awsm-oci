module Awsm::Oci
  # :nodoc:
  #
  # Security boundary for credentials: scheme, host and port together.
  record Origin, scheme : String, host : String, port : Int32 do
    def tls? : Bool
      scheme == "https"
    end

    def to_s(io : IO) : Nil
      io << scheme << "://" << host << ':' << port
    end
  end

  # :nodoc:
  #
  # A checked absolute HTTP(S) URL. Every URL a registry supplies (redirects,
  # upload locations, pagination links, token realms) becomes one of these
  # before it is used.
  struct Address
    getter origin : Origin
    @uri : URI

    protected def initialize(@uri : URI, @origin : Origin)
    end

    # Raises `ProtocolError` unless *url* is an HTTP(S) URL without embedded
    # credentials or characters that could corrupt a request line.
    def self.parse(url : String) : Address
      from(parse_uri(url), url)
    end

    # Resolves *reference* against this address. Raises `ProtocolError` if the
    # result is unusable or leaves HTTPS for plain HTTP.
    def resolve(reference : String) : Address
      target = Address.from(@uri.resolve(Address.parse_uri(reference)), reference)
      if origin.tls? && !target.origin.tls?
        raise ProtocolError.new("Refusing to leave HTTPS for #{target.origin}")
      end
      target
    end

    # Adds query parameters, keeping existing ones byte for byte.
    def with_query(params : URI::Params) : Address
      return self if params.empty?
      uri = @uri.dup
      uri.query = {uri.query.presence, params.to_s}.each.reject(Nil).join('&')
      Address.new(uri, origin)
    end

    # Path and query, as sent in the request line.
    def request_target : String
      @uri.request_target
    end

    # Value of the `Host` header.
    def authority : String
      default = origin.tls? ? 443 : 80
      host = @uri.host.to_s
      origin.port == default ? host : "#{host}:#{origin.port}"
    end

    # Omits the query, which may carry a signature.
    def to_s(io : IO) : Nil
      io << origin << @uri.path
    end

    protected def self.parse_uri(url : String) : URI
      raise ProtocolError.new("Registry supplied an unusable URL") if url.empty? || url.bytesize > 8192 || url.each_byte.any? { |byte| !(0x21 <= byte <= 0x7e) }
      URI.parse(url)
    rescue ex : URI::Error | ArgumentError | OverflowError
      raise ProtocolError.new("Registry supplied an unusable URL: #{ex.message}", cause: ex)
    end

    protected def self.from(uri : URI, source : String) : Address
      scheme = uri.scheme.try(&.downcase)
      host = uri.hostname.presence
      port = uri.port || (scheme == "https" ? 443 : 80)
      if host.nil? || uri.user || uri.password || !scheme.in?("http", "https") || !(1 <= port <= 65535)
        raise ProtocolError.new("Unusable URL #{source[0, 200].inspect}")
      end
      new(uri, Origin.new(scheme.to_s, host.downcase, port))
    end
  end
end
