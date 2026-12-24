module Awsm::Oci
  # A verified artifact returned by `Client#pull`.
  struct PullResult
    # Reference pinned to the digest of the manifest that was pulled. Pulling
    # it again yields the same bytes even if the tag moves.
    getter reference : Reference

    # The WebAssembly binary.
    getter bytes : Bytes

    # Whether the binary is a component rather than a core module, as told by
    # the binary itself.
    getter? component : Bool

    # Manifest of the artifact.
    getter manifest : Manifest

    # :nodoc:
    def initialize(@reference : Reference, @bytes : Bytes, @component : Bool, @manifest : Manifest)
    end
  end

  # What `Client#push` stored.
  struct PushResult
    # Reference pinned to the digest of the pushed manifest.
    getter reference : Reference

    # Descriptor of the pushed manifest, usable as another push's `subject`.
    getter descriptor : Descriptor

    # The pushed manifest.
    getter manifest : Manifest

    # :nodoc:
    def initialize(@reference : Reference, @descriptor : Descriptor, @manifest : Manifest)
    end
  end
end
