module Awsm::Oci
  # :nodoc:
  module Pagination
    private NEXT_LINK = /<([^<>]*)>((?:[^,"]|"[^"]*")*+)/
    private NEXT_REL  = /;\s*rel\s*=\s*(?:"(?:[^"]*\s)?next(?:\s[^"]*)?"|next)\s*(?:;|\z)/i

    # Address of the next page announced by the `Link` header of *response*,
    # which came from *address*. Raises `ProtocolError` if it lies on another
    # origin.
    def self.next_page(response : HTTP::Client::Response, address : Address) : Address?
      response.headers.get?("Link").try &.each do |value|
        next unless value.valid_encoding?
        value.scan(NEXT_LINK) do |match|
          next unless match[2].matches?(NEXT_REL)
          page = address.resolve(match[1])
          raise ProtocolError.new("Next page is on another server: #{page.origin}") unless page.origin == address.origin
          return page
        end
      end
    end
  end
end
