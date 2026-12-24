module Awsm::Oci
  # :nodoc:
  #
  # Access tokens obtained from token servers, by registry origin and scope.
  # Belongs to one client, hence to one set of credentials.
  class TokenCache
    private record Entry, token : BearerToken, expires_at : Time::Instant

    # Lifetime the token specification prescribes when none is given.
    DEFAULT_LIFETIME = 60_i64

    # Tokens are never kept for longer, whatever the server claims.
    MAX_LIFETIME = 3600_i64

    # Tokens this close to expiry are not used.
    MARGIN = 10_i64

    def initialize
      @lock = Sync::RWLock.new
      @entries = {} of {Origin, String} => Entry
    end

    def get(origin : Origin, scope : String) : BearerToken?
      now = Time.instant
      @lock.read { @entries[{origin, scope}]?.try { |entry| entry.token if entry.expires_at > now } }
    end

    def set(origin : Origin, scope : String, token : BearerToken, lifetime : Int64?) : Nil
      seconds = (lifetime || DEFAULT_LIFETIME).clamp(0_i64, MAX_LIFETIME) - MARGIN
      return unless seconds > 0
      now = Time.instant
      @lock.write do
        @entries.reject! { |_, entry| entry.expires_at <= now }
        @entries[{origin, scope}] = Entry.new(token, now + seconds.seconds)
      end
    end

    # Forgets *token*, unless another fiber has already replaced it.
    def delete(origin : Origin, scope : String, token : BearerToken) : Nil
      @lock.write do
        key = {origin, scope}
        @entries.delete(key) if @entries[key]?.try(&.token) == token
      end
    end
  end
end
