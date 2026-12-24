module Awsm::Oci
  # :nodoc:
  #
  # The registry, repository and access level a request is made for.
  record Target, origin : Origin, registry : String, repository : String, scope : String do
    # Address of an API endpoint below `/v2/`. *path* must consist of
    # validated parts.
    def endpoint(path : String) : Address
      Address.parse("#{origin.scheme}://#{registry}/v2/#{path}")
    end

    # Address of an API endpoint below `/v2/<repository>/`.
    def repository_endpoint(path : String) : Address
      endpoint("#{repository}/#{path}")
    end
  end

  # :nodoc:
  #
  # Performs requests on behalf of a `Target`: answers authentication
  # challenges and follows redirects.
  #
  # Credentials are only ever attached while talking to the target's own
  # origin. Once a redirect leaves it they are dropped for good, even if a
  # later one leads back, and challenges from elsewhere are not answered.
  class Session
    def initialize(@transport : Transport, @authenticator : Authenticator, @limits : Limits)
    end

    # Sends a request to *address* and yields the final response, whatever its
    # status, along with the address that produced it.
    def request(target : Target, method : String, address : Address, headers : HTTP::Headers = HTTP::Headers.new, body : Bytes? = nil, & : HTTP::Client::Response, Address -> T) : T forall T
      deadline = @transport.deadline
      home = address.origin == target.origin
      authorization = home ? @authenticator.initial(target) : nil
      challenged = false

      loop do
        challenges = nil
        follow(target, method, address, headers, body, authorization, deadline) do |response, final, trusted|
          if response.status_code == 401 && trusted && !challenged
            challenges = Challenge.parse_all(response.headers.get?("WWW-Authenticate") || [] of String)
          else
            return yield response, final
          end
        end
        challenged = true
        authorization = @authenticator.answer(target, challenges || [] of Challenge, authorization, deadline)
      end
    end

    # Follows redirects. Yields the final response, its address, and whether
    # every hop stayed at the target's origin.
    private def follow(target : Target, method : String, address : Address, headers : HTTP::Headers, body : Bytes?, authorization : String?, deadline : Deadline, & : HTTP::Client::Response, Address, Bool ->) : Nil
      trusted = address.origin == target.origin
      (@limits.redirects + 1).times do
        sent = headers.dup
        sent["Authorization"] = authorization if trusted && authorization
        location = @transport.exchange(address, method, sent, body, deadline) do |response|
          next_location = redirect(response, method)
          yield response, address, trusted unless next_location
          next_location
        end
        return unless location
        address = address.resolve(location)
        trusted &&= address.origin == target.origin
      end
      raise LimitExceededError.new("More than #{@limits.redirects} redirects")
    end

    private def redirect(response : HTTP::Client::Response, method : String) : String?
      # Other redirects would turn an upload into a GET.
      followed = method.in?("GET", "HEAD") ? {301, 302, 303, 307, 308} : {307, 308}
      response.headers["Location"]? if followed.includes?(response.status_code)
    end
  end
end
