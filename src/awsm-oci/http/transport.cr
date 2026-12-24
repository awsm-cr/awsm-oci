module Awsm::Oci
  # :nodoc:
  #
  # Point in time after which a request is abandoned.
  struct Deadline
    def initialize(span : Time::Span)
      @at = Time.instant + span
    end

    # Time left, capped at *limit*. Raises `TransportError` if none is.
    def remaining(limit : Time::Span) : Time::Span
      left = @at - Time.instant
      raise TransportError.new("Request took too long") unless left.positive?
      {left, limit}.min
    end
  end

  # :nodoc:
  #
  # Socket whose every read and write is bounded by a deadline, so that a peer
  # trickling bytes cannot outlast it.
  class DeadlineIO < IO
    include IO::Buffered

    def initialize(@socket : TCPSocket, @deadline : Deadline, @idle : Time::Span)
      @socket.sync = true
      @socket.read_buffering = false
    end

    def unbuffered_read(slice : Bytes) : Int32
      @socket.read_timeout = @deadline.remaining(@idle)
      @socket.read(slice)
    end

    def unbuffered_write(slice : Bytes) : Nil
      until slice.empty?
        @socket.write_timeout = @deadline.remaining(@idle)
        part = slice[0, {slice.size, 64 * 1024}.min]
        @socket.write(part)
        slice += part.size
      end
    end

    def unbuffered_flush : Nil
    end

    def unbuffered_close : Nil
      @socket.close
    end

    def unbuffered_rewind : NoReturn
      raise IO::Error.new("Can't rewind a socket")
    end

    def closed? : Bool
      @socket.closed?
    end
  end

  # :nodoc:
  #
  # Performs single HTTP exchanges on fresh connections. Knows nothing about
  # redirects or credentials, and never decompresses: digests are defined over
  # the bytes on the wire.
  class Transport
    def initialize(@timeouts : Timeouts, @tls : OpenSSL::SSL::Context::Client, @user_agent : String)
    end

    def deadline : Deadline
      Deadline.new(@timeouts.total)
    end

    # Sends a request and yields the response, whose body has not been read.
    # The connection is closed when the block returns.
    def exchange(address : Address, method : String, headers : HTTP::Headers, body : Bytes?, deadline : Deadline, & : HTTP::Client::Response -> T) : T forall T
      headers = headers.dup
      headers["Host"] = address.authority
      headers["User-Agent"] = @user_agent
      headers["Accept-Encoding"] = "identity"
      headers["Connection"] = "close"
      headers["Content-Length"] = (body ? body.size : 0).to_s unless method.in?("GET", "HEAD")

      io = connect(address.origin, deadline)
      begin
        response = guard(method, address) do
          io << method << ' ' << address.request_target << " HTTP/1.1\r\n"
          headers.serialize(io)
          io << "\r\n"
          begin
            io.write(body) if body
            io.flush
          rescue ex : IO::Error | OpenSSL::Error
            # Servers refuse large uploads by replying and hanging up without
            # reading them. That reply is worth more than the write error.
            next read_head(io, method) rescue raise ex
          end
          read_head(io, method)
        end
        yield response
      ensure
        close(io)
      end
    end

    # Reads the final response head, skipping a few informational ones.
    private def read_head(io : IO, method : String) : HTTP::Client::Response
      4.times do
        HTTP::Client::Response.from_io?(io, ignore_body: method == "HEAD", decompress: false) do |response|
          raise TransportError.new("Connection closed without a valid response") unless response
          return response unless response.status.informational?
        end
      end
      raise TransportError.new("Too many informational responses")
    end

    private def connect(origin : Origin, deadline : Deadline) : IO
      guard("CONNECT", origin) do
        timeout = deadline.remaining(@timeouts.connect)
        socket = TCPSocket.new(origin.host, origin.port, dns_timeout: timeout, connect_timeout: timeout)
        begin
          io = DeadlineIO.new(socket, deadline, @timeouts.idle)
          return io unless origin.tls?
          OpenSSL::SSL::Socket::Client.new(io, context: @tls, sync_close: true, hostname: origin.host)
        rescue ex
          socket.close
          raise ex
        end
      end
    end

    private def close(io : IO) : Nil
      io.close
    rescue IO::Error | OpenSSL::Error | TransportError
      # The exchange is over; a failing goodbye changes nothing.
    end

    # Converts every failure of the network stack into a `TransportError`.
    private def guard(method : String, target, &)
      yield
    rescue ex : Oci::Error
      raise ex
    rescue ex
      # The HTTP parser reports malformed responses as plain `Exception`s.
      raise TransportError.new("#{method} #{target} failed: #{ex.message}", cause: ex)
    end
  end
end
