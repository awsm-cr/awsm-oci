# HTTP server on an ephemeral port that records what it receives.
class TestServer
  record Seen, method : String, path : String, query : String, authorization : String?, headers : HTTP::Headers, body : Bytes

  getter host : String
  getter port : Int32
  @seen = [] of Seen
  @lock = Sync::RWLock.new

  def initialize(&@handler : HTTP::Server::Context, Bytes ->)
    @server = HTTP::Server.new do |context|
      request = context.request
      body = request.body.try(&.getb_to_end) || Bytes.empty
      @lock.write do
        @seen << Seen.new(request.method, request.path, request.query || "", request.headers["Authorization"]?, request.headers.dup, body)
      end
      begin
        @handler.call(context, body)
      rescue ex : IO::Error | HTTP::Server::ClientError
        # The client hung up, which several specs make it do.
      rescue ex
        STDERR.puts "Test server failed on #{request.method} #{request.resource}: #{ex.inspect_with_backtrace}"
        raise ex
      end
    end
    @port = @server.bind_tcp("127.0.0.1", 0).port
    @host = "127.0.0.1:#{@port}"
    spawn { @server.listen unless @server.closed? }
  end

  # The same server under a name that is a different origin.
  def alias_host : String
    "localhost:#{port}"
  end

  def seen : Array(Seen)
    @lock.read { @seen.dup }
  end

  def authorizations : Array(String)
    seen.compact_map(&.authorization)
  end

  def close : Nil
    @server.close
  end

  def self.open(handler : HTTP::Server::Context, Bytes ->, &)
    server = new(&handler)
    begin
      yield server
    ensure
      server.close
    end
  end
end

# Serves the given bytes for every request, without any HTTP framing.
def with_raw_server(&handler : TCPSocket ->)
  server = TCPServer.new("127.0.0.1", 0)
  spawn do
    while socket = server.accept?
      spawn do
        while (line = socket.gets) && !line.empty?
        end
        handler.call(socket)
      rescue IO::Error
      ensure
        socket.close
      end
    end
  end
  "127.0.0.1:#{server.local_address.port}"
end
