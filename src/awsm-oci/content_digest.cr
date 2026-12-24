module Awsm::Oci
  # A validated content digest: `sha256:<64 hex>` or `sha512:<128 hex>`.
  #
  # ```
  # digest = Awsm::Oci::ContentDigest.of("hello".to_slice)
  # digest.to_s # => "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
  # ```
  struct ContentDigest
    # Supported hash algorithms.
    enum Algorithm
      Sha256
      Sha512

      # Name used in digest strings.
      def id : String
        to_s.downcase
      end

      # Length of the hex-encoded hash.
      def hex_size : Int32
        sha256? ? 64 : 128
      end

      # Returns a fresh hasher.
      def hasher : ::Digest
        sha256? ? ::Digest::SHA256.new : ::Digest::SHA512.new
      end
    end

    # Hash algorithm.
    getter algorithm : Algorithm

    # Lowercase hex-encoded hash.
    getter hex : String

    protected def initialize(@algorithm : Algorithm, @hex : String)
    end

    # Hashes *bytes*.
    def self.of(bytes : Bytes, algorithm : Algorithm = Algorithm::Sha256) : ContentDigest
      new(algorithm, algorithm.hasher.update(bytes).hexfinal)
    end

    # Parses a digest string. Raises `InvalidDigestError` if it is malformed or
    # its algorithm is not supported.
    def self.parse(value : String) : ContentDigest
      name, separator, hex = value.partition(':')
      algorithm = Algorithm.values.find { |candidate| candidate.id == name }
      if separator.empty? || algorithm.nil?
        raise InvalidDigestError.new("Unsupported digest #{value[0, 160].inspect}: expected sha256:<hex> or sha512:<hex>")
      end
      unless hex.bytesize == algorithm.hex_size && hex.each_char.all? { |char| '0' <= char <= '9' || 'a' <= char <= 'f' }
        raise InvalidDigestError.new("Invalid #{name} digest #{value[0, 160].inspect}: expected #{algorithm.hex_size} lowercase hex characters")
      end
      new(algorithm, hex)
    end

    # Reads a digest string from JSON.
    def self.new(pull : JSON::PullParser) : ContentDigest
      parse(pull.read_string)
    end

    # Raises `DigestMismatchError` unless *bytes* hash to this digest.
    def verify!(bytes : Bytes) : Nil
      actual = ContentDigest.of(bytes, algorithm)
      raise DigestMismatchError.new(to_s, actual.to_s) unless actual == self
    end

    # Raises `DigestMismatchError` unless *hasher*, obtained from
    # `Algorithm#hasher`, has accumulated content with this digest.
    # Finalizes *hasher*.
    def verify!(hasher : ::Digest) : Nil
      actual = ContentDigest.new(algorithm, hasher.hexfinal)
      raise DigestMismatchError.new(to_s, actual.to_s) unless actual == self
    end

    def to_s(io : IO) : Nil
      io << algorithm.id << ':' << hex
    end

    def to_json(json : JSON::Builder) : Nil
      json.string(to_s)
    end
  end
end
