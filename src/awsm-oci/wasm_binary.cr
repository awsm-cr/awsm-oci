module Awsm::Oci
  # Just enough of the WebAssembly binary format to label an artifact: whether
  # it is a module or a component, and the names a component imports and
  # exports. It does not validate the binary.
  struct WasmBinary
    private MAGIC             = Bytes[0x00, 0x61, 0x73, 0x6d]
    private MODULE_VERSION    = Bytes[0x01, 0x00, 0x00, 0x00]
    private COMPONENT_VERSION = Bytes[0x0d, 0x00, 0x01, 0x00]

    private IMPORT_SECTION = 10_u8
    private EXPORT_SECTION = 11_u8

    # Whether the binary is a component rather than a core module.
    getter? component : Bool

    # Raises `UnsupportedArtifactError` unless *bytes* start with a module or
    # component preamble.
    def initialize(@bytes : Bytes)
      version = @bytes[4, 4] if @bytes.size >= 8 && @bytes[0, 4] == MAGIC
      @component = version == COMPONENT_VERSION
      unless @component || version == MODULE_VERSION
        raise UnsupportedArtifactError.new("Content is not a WebAssembly module or component")
      end
    end

    # Lists the names the component imports and exports at its top level.
    # Raises `UnsupportedArtifactError` if the binary is a module or malformed.
    def summary(target : String? = nil) : ComponentSummary
      raise UnsupportedArtifactError.new("A core module has no component interface") unless component?
      imports = [] of String
      exports = [] of String
      reader = Reader.new(@bytes[8..])
      until reader.done?
        id = reader.byte
        section = Reader.new(reader.take(reader.u32))
        case id
        when IMPORT_SECTION
          section.u32.times do
            imports << section.name
            section.skip_extern_type
          end
        when EXPORT_SECTION
          section.u32.times do
            exports << section.name
            section.skip_sort_index
            section.skip_extern_type if section.byte == 1
          end
        end
      end
      ComponentSummary.new(exports, imports, target)
    end

    # Bounds-checked cursor over component sections.
    private class Reader
      def initialize(@bytes : Bytes)
      end

      def done? : Bool
        @bytes.empty?
      end

      def take(count : UInt32) : Bytes
        malformed! if count > @bytes.size
        taken = @bytes[0, count.to_i]
        @bytes += count.to_i
        taken
      end

      def byte : UInt8
        take(1)[0]
      end

      def u32 : UInt32
        value = 0_u64
        5.times do |index|
          current = byte
          value |= (current & 0x7f).to_u64 << (7 * index)
          if current < 0x80
            malformed! if value > UInt32::MAX
            return value.to_u32
          end
        end
        malformed!
      end

      # Reads an extern name and skips its attributes.
      def name : String
        kind = byte
        malformed! if kind > 2
        text = String.new(take(u32))
        malformed! unless text.valid_encoding?
        if kind == 2
          u32.times do
            malformed! if byte > 2
            take(u32)
          end
        end
        text
      end

      def skip_sort_index : Nil
        byte if byte == 0 # core sorts have a second byte
        u32
      end

      def skip_extern_type : Nil
        case byte
        when 0 # core module
          malformed! unless byte == 0x11
          u32
        when 1, 4, 5 # func, component, instance
          u32
        when 2 # value: equal to an index, or of a type
          byte
          u32
        when 3 # type: equal to an index, or a fresh resource
          u32 if byte == 0
        else
          malformed!
        end
      end

      private def malformed! : NoReturn
        raise UnsupportedArtifactError.new("Malformed WebAssembly component")
      end
    end
  end
end
