# Runs an HTTPS server for `localhost` with a throwaway self-signed
# certificate, and yields its address and a client context that trusts it.
# With *realm*, every request is challenged for a token from there.
def with_tls_registry(realm : String? = nil, &)
  key = File.tempname("awsm-oci", ".key")
  certificate = File.tempname("awsm-oci", ".crt")
  status = Process.run("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", certificate,
  ])
  raise "openssl could not create a certificate" unless status.success?

  server_context = OpenSSL::SSL::Context::Server.new
  server_context.private_key = key
  server_context.certificate_chain = certificate
  client_context = OpenSSL::SSL::Context::Client.new
  client_context.ca_certificates = certificate

  server = HTTP::Server.new do |context|
    if realm
      context.response.status_code = 401
      context.response.headers["WWW-Authenticate"] = %(Bearer realm="#{realm}")
    end
  end
  port = server.bind_tls("127.0.0.1", server_context).port
  spawn { server.listen }
  begin
    yield "localhost:#{port}", client_context
  ensure
    server.close
  end
ensure
  File.delete?(key) if key
  File.delete?(certificate) if certificate
end
