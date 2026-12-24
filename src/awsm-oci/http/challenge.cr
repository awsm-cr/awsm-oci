module Awsm::Oci
  # :nodoc:
  #
  # One challenge of a `WWW-Authenticate` header (RFC 9110, section 11).
  struct Challenge
    # Lowercase authentication scheme.
    getter scheme : String

    # Parameters by lowercase name.
    getter params : Hash(String, String)

    def initialize(@scheme : String, @params : Hash(String, String))
    end

    # Parses every challenge in the given header values. Text that does not
    # follow the grammar ends the value it appears in.
    def self.parse_all(values : Enumerable(String)) : Array(Challenge)
      values.flat_map { |value| parse(value) }.to_a
    end

    private TOKEN = /[!#$%&'*+.^_`|~0-9A-Za-z-]+/
    private PARAM = /\G[ \t]*(#{TOKEN})[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*+)"|(#{TOKEN}))/
    private NAME  = /\G[ \t]*(#{TOKEN})(?:[ \t]+|(?=,|\z))/

    private def self.parse(value : String) : Array(Challenge)
      challenges = [] of Challenge
      return challenges unless value.valid_encoding?
      scanner = StringScanner.new(value)
      until scanner.eos?
        if challenges.last? && scanner.scan(PARAM)
          quoted = scanner[2]?
          text = quoted ? quoted.gsub(/\\(.)/, "\\1") : scanner[3]
          challenges.last.params[scanner[1].downcase] = text
        elsif scanner.scan(NAME)
          challenges << Challenge.new(scanner[1].downcase, {} of String => String)
        elsif !scanner.scan(/[ \t]*,/)
          break
        end
      end
      challenges
    end
  end
end
