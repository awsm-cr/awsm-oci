module Awsm::Oci
  # :nodoc:
  #
  # The tag under which clients maintain the list of manifests referring to
  # *subject* on registries without the referrers API.
  def self.referrers_tag(subject : ContentDigest) : String
    "#{subject.algorithm.id}-#{subject.hex[0, 64]}"
  end

  # Discovery and bookkeeping of manifests that refer to another one, such as
  # signatures and SBOMs.
  class Client
    # Lists the manifests whose `subject` is the manifest *ref* is pinned to,
    # optionally only those of *artifact_type*.
    #
    # Falls back to the referrers tag on registries without the referrers API.
    # Raises `InvalidReferenceError` if *ref* has no digest.
    def referrers(ref : String | Reference, artifact_type : String? = nil) : Array(Descriptor)
      reference = parse(ref)
      subject = reference.digest || raise InvalidReferenceError.new("Listing referrers needs a digest: #{reference}")
      target = target(reference)
      address = target.repository_endpoint("referrers/#{subject}")
      address = address.with_query(URI::Params{"artifactType" => artifact_type}) if artifact_type

      found = [] of Descriptor
      begin
        each_page(target, address, MediaType::OCI_INDEX) do |bytes|
          found.concat(parse_index(bytes).manifests)
        end
      rescue NotFoundError
        found = tagged_referrers(reference, subject).try(&.manifests) || [] of Descriptor
      end
      # Registries may ignore the filter.
      artifact_type ? found.select(&.artifact_type.== artifact_type) : found
    end

    private def parse_index(bytes : Bytes) : Index
      ManifestDocument.parse(bytes, MediaType::OCI_INDEX, ContentDigest.of(bytes)).index
    end

    private def tagged_referrers(reference : Reference, subject : ContentDigest) : Index?
      fetch(Reference.new(reference.registry, reference.repository, Oci.referrers_tag(subject))).index
    rescue NotFoundError
      nil
    end

    # Adds *descriptor* to the referrers tag of *subject*.
    private def add_tagged_referrer(reference : Reference, subject : ContentDigest, descriptor : Descriptor) : Nil
      current = tagged_referrers(reference, subject)
      manifests = current ? current.manifests : [] of Descriptor
      return if manifests.any?(&.digest.== descriptor.digest)
      index = Index.new(manifests + [descriptor], annotations: current.try(&.annotations))
      tag = Reference.new(reference.registry, reference.repository, Oci.referrers_tag(subject))
      put_manifest(tag, index.to_json.to_slice, MediaType::OCI_INDEX) { }
    end
  end
end
