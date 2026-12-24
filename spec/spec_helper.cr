require "spec"
require "http/server"
require "uuid"
require "../src/awsm-oci"

# Minimal valid WebAssembly core module magic header + version (`\0asm\1\0\0\0`).
SAMPLE_WASM_MODULE = Bytes[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]

# Minimal WebAssembly component header (`\0asm\x0d\0\x01\0`).
SAMPLE_WASM_COMPONENT = Bytes[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00]

# In-process OCI Distribution Spec v1.1 mock registry backed by `HTTP::Server`
# on an ephemeral localhost port (`0`). Thread-safe via `Sync::RWLock`.
class MockOciRegistry
  getter port : Int32
  getter host : String
  property? require_bearer_auth : Bool
  property expected_username : String?
  property expected_password : String?
  property? tamper_blobs : Bool
  property? redirect_blobs : Bool

  @lock = Sync::RWLock.new
  @blobs = {} of {String, String} => Bytes
  @manifests = {} of {String, String} => {String, Bytes} # {repo, ref} => {content_type, body}
  @tags = {} of String => Set(String)
  @uploads = {} of String => String # uuid => repo
  @issued_tokens = Set(String).new
  @token_requests = Atomic(Int32).new(0)
  @blob_upload_puts = Atomic(Int32).new(0)

  def initialize(
    @require_bearer_auth : Bool = false,
    @expected_username : String? = nil,
    @expected_password : String? = nil,
    @tamper_blobs : Bool = false,
    @redirect_blobs : Bool = false,
  )
    @server = HTTP::Server.new do |ctx|
      handle_request(ctx)
    end
    address = @server.bind_tcp("127.0.0.1", 0)
    @port = address.port
    @host = "127.0.0.1:#{@port}"

    spawn do
      @server.listen
    end
    Fiber.yield
  end

  def token_request_count : Int32
    @token_requests.get
  end

  def blob_upload_put_count : Int32
    @blob_upload_puts.get
  end

  def put_raw_manifest(repo : String, ref : String, content_type : String, body : Bytes) : Nil
    @lock.write do
      @manifests[{repo, ref}] = {content_type, body}
      unless ref.starts_with?("sha256:")
        (@tags[repo] ||= Set(String).new) << ref
      end
    end
  end

  def put_raw_blob(repo : String, digest : String, body : Bytes) : Nil
    @lock.write do
      @blobs[{repo, digest}] = body
    end
  end

  def close : Nil
    @server.close
  end

  private def handle_request(ctx : HTTP::Server::Context) : Nil
    path = ctx.request.path
    method = ctx.request.method

    if path == "/token"
      handle_token(ctx)
      return
    end

    if path.starts_with?("/redirected-blob/")
      handle_redirected_blob(ctx)
      return
    end

    if @require_bearer_auth && !authorized?(ctx)
      scope = infer_scope(path, method)
      ctx.response.status_code = 401
      ctx.response.headers["WWW-Authenticate"] =
        %(Bearer realm="http://#{@host}/token",service="#{@host}",scope="#{scope}")
      ctx.response.content_type = "application/json"
      ctx.response.print(%({"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}))
      return
    end

    if path == "/v2/" || path == "/v2"
      ctx.response.status_code = 200
      ctx.response.headers["Docker-Distribution-Api-Version"] = "registry/2.0"
      return
    end

    if match = path.match(/\A\/v2\/(.+)\/tags\/list\z/)
      handle_tags_list(ctx, match[1])
      return
    end

    if match = path.match(/\A\/v2\/(.+)\/blobs\/uploads\/([^\/]+)\z/)
      handle_blob_upload_put(ctx, match[1], match[2])
      return
    end

    if match = path.match(/\A\/v2\/(.+)\/blobs\/uploads\/?\z/)
      handle_blob_upload_post(ctx, match[1])
      return
    end

    if match = path.match(/\A\/v2\/(.+)\/blobs\/([^\/]+)\z/)
      handle_blob(ctx, match[1], match[2])
      return
    end

    if match = path.match(/\A\/v2\/(.+)\/manifests\/([^\/]+)\z/)
      handle_manifest(ctx, match[1], match[2])
      return
    end

    ctx.response.status_code = 404
    ctx.response.print(%({"errors":[{"code":"UNSUPPORTED","message":"unknown endpoint"}]}))
  end

  private def handle_token(ctx : HTTP::Server::Context) : Nil
    @token_requests.add(1)
    if expected_user = @expected_username
      expected_pass = @expected_password || ""
      expected_header = "Basic #{Base64.strict_encode("#{expected_user}:#{expected_pass}")}"
      if ctx.request.headers["Authorization"]? != expected_header
        ctx.response.status_code = 401
        ctx.response.print(%({"errors":[{"code":"UNAUTHORIZED","message":"invalid credentials"}]}))
        return
      end
    end

    token = "tok_#{UUID.random}"
    @lock.write { @issued_tokens << token }
    ctx.response.status_code = 200
    ctx.response.content_type = "application/json"
    ctx.response.print({token: token, expires_in: 300}.to_json)
  end

  private def authorized?(ctx : HTTP::Server::Context) : Bool
    auth = ctx.request.headers["Authorization"]?
    return false unless auth && auth.starts_with?("Bearer ")
    token = auth[7..]
    @lock.read { @issued_tokens.includes?(token) }
  end

  private def infer_scope(path : String, method : String) : String
    if match = path.match(/\A\/v2\/(.+)\/(?:manifests|blobs|tags)\//)
      action = (method == "PUT" || method == "POST" || method == "PATCH") ? "pull,push" : "pull"
      "repository:#{match[1]}:#{action}"
    else
      ""
    end
  end

  private def handle_blob_upload_post(ctx : HTTP::Server::Context, repo : String) : Nil
    unless ctx.request.method == "POST"
      ctx.response.status_code = 405
      return
    end

    if digest = ctx.request.query_params["digest"]?
      body = read_body(ctx)
      @lock.write { @blobs[{repo, digest}] = body }
      ctx.response.status_code = 201
      ctx.response.headers["Docker-Content-Digest"] = digest
      ctx.response.headers["Location"] = "/v2/#{repo}/blobs/#{digest}"
      return
    end

    upload_id = UUID.random.to_s
    @lock.write { @uploads[upload_id] = repo }
    ctx.response.status_code = 202
    ctx.response.headers["Location"] = "/v2/#{repo}/blobs/uploads/#{upload_id}"
    ctx.response.headers["Docker-Upload-UUID"] = upload_id
  end

  private def handle_blob_upload_put(ctx : HTTP::Server::Context, repo : String, upload_id : String) : Nil
    unless ctx.request.method == "PUT"
      ctx.response.status_code = 405
      return
    end

    digest = ctx.request.query_params["digest"]?
    unless digest
      ctx.response.status_code = 400
      ctx.response.print(%({"errors":[{"code":"DIGEST_INVALID","message":"missing digest"}]}))
      return
    end

    body = read_body(ctx)
    @blob_upload_puts.add(1)
    @lock.write do
      @uploads.delete(upload_id)
      @blobs[{repo, digest}] = body
    end
    ctx.response.status_code = 201
    ctx.response.headers["Docker-Content-Digest"] = digest
    ctx.response.headers["Location"] = "/v2/#{repo}/blobs/#{digest}"
  end

  private def handle_blob(ctx : HTTP::Server::Context, repo : String, digest : String) : Nil
    blob = @lock.read { @blobs[{repo, digest}]? }
    unless blob
      ctx.response.status_code = 404
      ctx.response.print(%({"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown"}]}))
      return
    end

    if ctx.request.method == "HEAD"
      ctx.response.status_code = 200
      ctx.response.headers["Content-Length"] = blob.size.to_s
      ctx.response.headers["Docker-Content-Digest"] = digest
      return
    end

    if @redirect_blobs
      ctx.response.status_code = 307
      ctx.response.headers["Location"] = "/redirected-blob/#{repo}/#{digest}"
      return
    end

    send_blob_bytes(ctx, digest, blob)
  end

  private def handle_redirected_blob(ctx : HTTP::Server::Context) : Nil
    if match = ctx.request.path.match(/\A\/redirected-blob\/(.+)\/(sha256:[a-f0-9]+)\z/)
      repo = match[1]
      digest = match[2]
      blob = @lock.read { @blobs[{repo, digest}]? }
      if blob
        send_blob_bytes(ctx, digest, blob)
        return
      end
    end
    ctx.response.status_code = 404
  end

  private def send_blob_bytes(ctx : HTTP::Server::Context, digest : String, blob : Bytes) : Nil
    payload = if @tamper_blobs && blob.size > 0
                corrupted = blob.dup
                corrupted[0] = corrupted[0] ^ 0xff_u8
                corrupted
              else
                blob
              end
    ctx.response.status_code = 200
    ctx.response.headers["Docker-Content-Digest"] = digest
    ctx.response.content_type = "application/octet-stream"
    ctx.response.write(payload)
  end

  private def handle_manifest(ctx : HTTP::Server::Context, repo : String, ref : String) : Nil
    case ctx.request.method
    when "PUT"
      body = read_body(ctx)
      content_type = ctx.request.headers["Content-Type"]? || Awsm::Oci::MediaType::OCI_MANIFEST
      digest = Awsm::Oci.sha256_digest(body)
      @lock.write do
        @manifests[{repo, ref}] = {content_type, body}
        @manifests[{repo, digest}] = {content_type, body}
        unless ref.starts_with?("sha256:")
          (@tags[repo] ||= Set(String).new) << ref
        end
      end
      ctx.response.status_code = 201
      ctx.response.headers["Docker-Content-Digest"] = digest
      ctx.response.headers["Location"] = "/v2/#{repo}/manifests/#{digest}"
    when "HEAD", "GET"
      entry = @lock.read { @manifests[{repo, ref}]? }
      unless entry
        ctx.response.status_code = 404
        ctx.response.print(%({"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}))
        return
      end
      content_type, body = entry
      digest = Awsm::Oci.sha256_digest(body)
      ctx.response.status_code = 200
      ctx.response.content_type = content_type
      ctx.response.headers["Docker-Content-Digest"] = digest
      ctx.response.headers["Content-Length"] = body.size.to_s
      ctx.response.write(body) if ctx.request.method == "GET"
    else
      ctx.response.status_code = 405
    end
  end

  private def handle_tags_list(ctx : HTTP::Server::Context, repo : String) : Nil
    tags = @lock.read { @tags[repo]?.try(&.to_a.sort!) }
    unless tags
      ctx.response.status_code = 404
      ctx.response.print(%({"errors":[{"code":"NAME_UNKNOWN","message":"repository not found"}]}))
      return
    end

    if last = ctx.request.query_params["last"]?
      tags = tags.select { |t| t > last }
    end
    if n = ctx.request.query_params["n"]?.try(&.to_i?)
      tags = tags.first(n)
    end

    ctx.response.status_code = 200
    ctx.response.content_type = "application/json"
    ctx.response.print({name: repo, tags: tags}.to_json)
  end

  private def read_body(ctx : HTTP::Server::Context) : Bytes
    if body = ctx.request.body
      body.getb_to_end
    else
      Bytes.empty
    end
  end
end
