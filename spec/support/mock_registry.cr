# Registry implementing the distribution specification faithfully enough to
# exercise every client operation. Refuses content that does not match its
# digest, and out-of-order chunks.
class MockRegistry
  getter server : TestServer
  property? referrers_api = true
  property page_size = 100
  property min_chunk : Int32?
  property credential : BasicCredential?
  property? token_auth = false

  @blobs = {} of String => Bytes
  @manifests = {} of String => {String, Bytes}
  @uploads = {} of String => IO::Memory
  @tokens = {} of String => String
  @lock = Sync::RWLock.new

  def initialize
    @server = uninitialized TestServer
    @server = TestServer.new { |context, body| @lock.write { handle(context, body) } }
  end

  def self.open(&)
    registry = new
    begin
      yield registry
    ensure
      registry.server.close
    end
  end

  def host : String
    server.host
  end

  def put_manifest(repository : String, reference : String, type : String, body : String) : ContentDigest
    digest = ContentDigest.of(body.to_slice)
    @lock.write do
      @manifests["#{repository}@#{reference}"] = {type, body.to_slice}
      @manifests["#{repository}@#{digest}"] = {type, body.to_slice}
    end
    digest
  end

  private def handle(context : HTTP::Server::Context, body : Bytes) : Nil
    request, response = context.request, context.response
    return token(context, body) if request.path == "/token"
    return unless authorized?(context)
    case path = request.path
    when "/v2/"                              then response.status_code = 200
    when %r(\A/v2/(.+)/tags/list\z)          then tags(context, $1)
    when %r(\A/v2/(.+)/referrers/(.+)\z)     then referrers(context, $1, $2)
    when %r(\A/v2/(.+)/blobs/uploads/(.*)\z) then upload(context, $1, $2, body)
    when %r(\A/v2/(.+)/blobs/(.+)\z)         then content(context, @blobs["#{$1}@#{$2}"]?, "application/octet-stream")
    when %r(\A/v2/(.+)/manifests/(.+)\z)     then manifest(context, $1, $2, body)
    else                                          response.status_code = 404
    end
  end

  private def authorized?(context) : Bool
    expected = @credential
    return true unless expected
    given = context.request.headers["Authorization"]?
    needed = context.request.method.in?("GET", "HEAD") ? "pull" : "push"
    if token_auth?
      scope = given.try(&.lchop?("Bearer ")).try { |token| @tokens[token]? }
      return true if scope && scope.partition(':')[2].includes?(needed)
      context.response.headers["WWW-Authenticate"] = %(Bearer realm="http://#{host}/token",service="mock, \\"quoted\\"",scope="repository:other/repo:pull,push")
    else
      return true if given == expected.authorization
      context.response.headers["WWW-Authenticate"] = %(Basic realm="mock")
    end
    context.response.status_code = 401
    false
  end

  private def token(context, body) : Nil
    request = context.request
    if request.method == "POST"
      params = URI::Params.parse(String.new(body))
      allowed = params["grant_type"]? == "refresh_token" && params["refresh_token"]? == "refresh me"
    else
      params = request.query_params
      allowed = request.headers["Authorization"]? == @credential.try(&.authorization)
    end
    return context.response.status_code = 401 unless allowed && params["service"]? == %(mock, "quoted")
    token = "token-#{@tokens.size}"
    @tokens[token] = params["scope"]? || ""
    context.response.print({access_token: token, expires_in: 300}.to_json)
  end

  private def tags(context, repository) : Nil
    prefix = "#{repository}@"
    names = @manifests.keys.compact_map(&.lchop?(prefix)).reject(&.includes?(':')).sort!
    paginate(context, names) { |page| {name: repository, tags: page}.to_json }
  end

  private def referrers(context, repository, subject) : Nil
    return context.response.status_code = 404 unless referrers_api?
    found = @manifests.compact_map do |key, (type, bytes)|
      next unless key.starts_with?("#{repository}@sha256:")
      manifest = Manifest.from_json(String.new(bytes))
      next unless manifest.subject.try(&.digest.to_s) == subject
      Descriptor.new(type, ContentDigest.of(bytes), bytes.size.to_i64, artifact_type: manifest.artifact_type || manifest.config.media_type)
    end
    context.response.content_type = MediaType::OCI_INDEX
    paginate(context, found) { |page| Index.new(page).to_json }
  end

  private def paginate(context, items : Array(T), & : Array(T) -> String) : Nil forall T
    start = context.request.query_params["start"]?.try(&.to_i) || 0
    size = context.request.query_params["n"]?.try(&.to_i) || page_size
    if start + size < items.size
      context.response.headers["Link"] = %(<#{context.request.path}?n=#{size}&start=#{start + size}>; rel="next")
    end
    context.response.print(yield items[start, size]? || [] of T)
  end

  private def upload(context, repository, id, body) : Nil
    request, response = context.request, context.response
    if request.method == "POST"
      id = "session-#{@uploads.size}"
      @uploads[id] = IO::Memory.new
      min_chunk.try { |size| response.headers["OCI-Chunk-Min-Length"] = size.to_s }
      response.status_code = 202
    else
      data = @uploads[id]? || return response.status_code = 404
      if range = request.headers["Content-Range"]?
        return response.status_code = 416 unless range == "#{data.size}-#{data.size + body.size - 1}"
      end
      data.write(body)
      if request.method == "PATCH"
        response.status_code = 202
        response.headers["Range"] = "0-#{data.size - 1}"
      else
        digest = request.query_params["digest"]
        ContentDigest.parse(digest).verify!(data.to_slice)
        @blobs["#{repository}@#{digest}"] = data.to_slice
        response.status_code = 201
      end
    end
    response.headers["Location"] = "/v2/#{repository}/blobs/uploads/#{id}?state=a%2Fb"
  end

  private def manifest(context, repository, reference, body) : Nil
    request, response = context.request, context.response
    key = "#{repository}@#{reference}"
    unless request.method == "PUT"
      type, bytes = @manifests[key]? || {"", nil}
      return content(context, bytes, type)
    end
    type = request.headers["Content-Type"]
    digest = ContentDigest.of(body)
    if type == MediaType::OCI_MANIFEST
      manifest = Manifest.from_json(String.new(body))
      missing = [manifest.config, *manifest.layers].reject { |blob| @blobs.has_key?("#{repository}@#{blob.digest}") }
      unless missing.empty?
        response.status_code = 400
        return response.print(%({"errors":[{"code":"MANIFEST_BLOB_UNKNOWN","message":"push blobs first"}]}))
      end
      response.headers["OCI-Subject"] = manifest.subject.not_nil!.digest.to_s if manifest.subject && referrers_api?
    end
    @manifests[key] = @manifests["#{repository}@#{digest}"] = {type, body}
    response.headers["Docker-Content-Digest"] = digest.to_s
    response.status_code = 201
  end

  private def content(context, bytes : Bytes?, type : String) : Nil
    response = context.response
    return response.status_code = 404 unless bytes
    response.content_type = type
    response.content_length = bytes.size
    response.headers["Docker-Content-Digest"] = ContentDigest.of(bytes).to_s
    response.write(bytes) unless context.request.method == "HEAD"
  end
end
