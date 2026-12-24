module Awsm::Oci
  # :nodoc:
  #
  # Bounded access to response bodies.
  module Body
    # Copies the body to *output* and *hasher*, stopping with
    # `LimitExceededError` before writing more than *limit* bytes.
    # Returns the number of bytes copied.
    def self.copy(response : HTTP::Client::Response, output : IO, limit : Int64, hasher : ::Digest? = nil) : Int64
      announced = response.headers["Content-Length"]?.try(&.to_i64?)
      raise too_large(limit) if announced && announced > limit
      input = response.body_io?
      return 0_i64 unless input

      buffer = uninitialized UInt8[16384]
      total = 0_i64
      while (count = read(input, buffer.to_slice)) > 0
        total += count
        raise too_large(limit) if total > limit
        chunk = buffer.to_slice[0, count]
        hasher.try &.update(chunk)
        output.write(chunk)
      end
      if announced && total < announced
        raise TransportError.new("Connection closed after #{total} of #{announced} bytes")
      end
      total
    end

    # Reads the whole body, at most *limit* bytes.
    def self.read(response : HTTP::Client::Response, limit : Int64) : Bytes
      memory = IO::Memory.new
      copy(response, memory, limit)
      memory.to_slice
    end

    # Raises the error matching the response unless its status is in *expected*.
    def self.check!(response : HTTP::Client::Response, expected : Enumerable(Int32)) : Nil
      status = response.status_code
      return if expected.includes?(status)
      message = begin
        String.new(read(response, 64_i64 * 1024))
      rescue LimitExceededError | TransportError
        ""
      end
      case status
      when 401, 403 then raise AuthenticationError.new(RegistryError.new(status, message).message)
      when 404      then raise NotFoundError.new(status, message)
      else               raise RegistryError.new(status, message)
      end
    end

    private def self.read(input : IO, buffer : Bytes) : Int32
      input.read(buffer)
    rescue ex : IO::Error | OpenSSL::Error
      raise TransportError.new("Reading response failed: #{ex.message}", cause: ex)
    end

    private def self.too_large(limit : Int64) : LimitExceededError
      LimitExceededError.new("Response is larger than #{limit} bytes")
    end
  end
end
