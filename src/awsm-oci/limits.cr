module Awsm::Oci
  # Upper bounds on what a registry can make the client read or store.
  # Exceeding one raises `LimitExceededError`.
  struct Limits
    # Largest manifest, index or page of a listing, in bytes.
    getter manifest_size : Int64

    # Largest listing of tags or referrers, over all pages, in bytes.
    getter listing_size : Int64

    # Largest blob, in bytes.
    getter blob_size : Int64

    # Largest token response, in bytes.
    getter token_size : Int64

    # Most pages followed in a listing.
    getter pages : Int32

    # Most redirects followed for one request.
    getter redirects : Int32

    def initialize(
      @manifest_size : Int64 = 4_i64 * 1024 * 1024,
      @listing_size : Int64 = 64_i64 * 1024 * 1024,
      @blob_size : Int64 = 256_i64 * 1024 * 1024,
      @token_size : Int64 = 1024_i64 * 1024,
      @pages : Int32 = 1000,
      @redirects : Int32 = 5,
    )
    end
  end

  # Time bounds applied to every HTTP request.
  struct Timeouts
    # Bound on resolving and connecting.
    getter connect : Time::Span

    # Longest the peer may stay silent while sending or receiving.
    getter idle : Time::Span

    # Bound on the whole request, including redirects and authentication, so a
    # registry cannot hold a request open by trickling bytes.
    getter total : Time::Span

    def initialize(
      @connect : Time::Span = 10.seconds,
      @idle : Time::Span = 30.seconds,
      @total : Time::Span = 10.minutes,
    )
    end
  end
end
