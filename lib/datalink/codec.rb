# frozen_string_literal: true

require "datalink/error"

module Datalink
  # The four ways a codec object is built (routescope
  # docs/design/protocol-conventions.md, part 1): from field values, a
  # Hash, its wire octets, or another instance. All four give the same
  # object, and the same encode is the measure:
  #
  #   IPv4.new(src: "10.0.0.1", dst: "10.0.0.2", protocol: 1)
  #   IPv4.new({ "src" => "10.0.0.1", ... })      # what to_hash gives
  #   IPv4.new(octets)                            # a binary String
  #   IPv4.new(other)                             # re-parsed from other.encode
  #
  # A class defines decode(octets) => a Hash in to_hash's form, and
  # assign(hash). Octet fields are hex in a Hash, as to_hash writes them,
  # so the one Hash form serves all four ways.
  #
  # Building never validates (Validation does that). Only what cannot be
  # represented is refused, with ParseError.
  module Codec
    def self.included(base) = base.extend(ClassMethods)

    module ClassMethods
      def parse(octets) = new(octets.b)
    end

    def initialize(arg = nil, **fields)
      h = case arg
          when nil then fields
          when String then self.class.decode(arg.b)
          when Hash then arg.transform_keys(&:to_sym).merge(fields)
          when self.class then arg.respond_to?(:copy_source) ? arg.copy_source : self.class.decode(arg.encode)
          else raise ArgumentError, "cannot build #{self.class} from a #{arg.class}"
          end
      assign(h)
    end

    def to_shex = encode.unpack1("H*")

    def ==(other) = other.instance_of?(self.class) && other.encode == encode
    alias eql? ==

    def hash = encode.hash

    module_function

    # The octets a hex String holds; a String that is already octets is
    # taken as given, and a codec object gives its encode.
    def octets(hex)
      return String.new(encoding: Encoding::BINARY) if hex.nil?
      return hex.encode.b if !hex.is_a?(String) && hex.respond_to?(:encode)
      return hex.b if hex.encoding == Encoding::BINARY

      [hex.to_s.delete(" :")].pack("H*")
    end

    def hex(octets) = octets.to_s.unpack1("H*")

    # RFC 1071: the one's complement of the one's complement sum of 16-bit
    # words, an odd octet padded with zero. RFC 792 and RFC 4443 2.3 use
    # it for ICMP, RFC 791 for the IPv4 header, RFC 4884 7 for the
    # extension structure.
    def checksum(octets)
      b = octets.b
      b += "\x00".b if b.bytesize.odd?
      sum = b.unpack("n*").sum
      sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
      ~sum & 0xffff
    end
  end
end
