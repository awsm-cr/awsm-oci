module Awsm::Oci
  # :nodoc:
  #
  # Uploads blobs, whole or in chunks.
  class BlobUpload
    # *chunk_size* is the size of the parts blobs are sent in, or `nil` to send
    # each in a single request.
    def initialize(@session : Session, @chunk_size : Int32?)
    end

    # Uploads *bytes* unless the repository already has them.
    def upload(target : Target, bytes : Bytes, digest : ContentDigest) : Nil
      return if exists?(target, digest)
      location, minimum = start(target)
      if chunk_size = @chunk_size
        location = send_chunks(target, location, bytes, {chunk_size.to_i64, minimum}.max)
        finish(target, location, digest, nil)
      else
        finish(target, location, digest, bytes)
      end
    end

    # Whether the repository has a blob with *digest*.
    def exists?(target : Target, digest : ContentDigest) : Bool
      @session.request(target, "HEAD", target.repository_endpoint("blobs/#{digest}")) do |response|
        next false if response.status_code == 404
        Body.check!(response, {200})
        true
      end
    end

    # Opens an upload session. Returns its address and the registry's minimum
    # chunk size.
    private def start(target : Target) : {Address, Int64}
      @session.request(target, "POST", target.repository_endpoint("blobs/uploads/")) do |response, address|
        Body.check!(response, {202})
        minimum = response.headers["OCI-Chunk-Min-Length"]?.try(&.to_i64?) || 0_i64
        {location(response, address), minimum}
      end
    end

    private def send_chunks(target : Target, address : Address, bytes : Bytes, size : Int64) : Address
      offset = 0
      while offset < bytes.size
        chunk = bytes[offset, {size, (bytes.size - offset).to_i64}.min.to_i]
        last = offset + chunk.size - 1
        headers = HTTP::Headers{
          "Content-Type"  => "application/octet-stream",
          "Content-Range" => "#{offset}-#{last}",
        }
        address = @session.request(target, "PATCH", address, headers, chunk) do |response, final|
          Body.check!(response, {202})
          range = response.headers["Range"]?
          if range && range.lchop("bytes=") != "0-#{last}"
            raise ProtocolError.new("Registry received #{range.inspect} instead of 0-#{last}")
          end
          location(response, final)
        end
        offset += chunk.size
      end
      address
    end

    private def finish(target : Target, address : Address, digest : ContentDigest, bytes : Bytes?) : Nil
      headers = HTTP::Headers.new
      headers["Content-Type"] = "application/octet-stream" if bytes
      address = address.with_query(URI::Params{"digest" => digest.to_s})
      @session.request(target, "PUT", address, headers, bytes) do |response|
        Body.check!(response, {201})
      end
    end

    private def location(response : HTTP::Client::Response, address : Address) : Address
      location = response.headers["Location"]? || raise ProtocolError.new("Registry did not say where to upload")
      address.resolve(location)
    end
  end
end
