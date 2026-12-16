# frozen_string_literal: true

require "ipaddr"
require "datalink/codec"
require "datalink/mpls"
require "datalink/capture/fields"

module Datalink
  # The ICMP extension structure (RFC 4884 section 7): a 4-octet header,
  # version 2, a checksum, then objects (section 8). It follows the
  # original datagram of an extendable error, or makes the body of an
  # Extended Echo Request (RFC 8335 section 2).
  #
  # Octets that do not make a whole object are kept as +trailing+, so a
  # structure parsed from a capture encodes back to the same octets.
  class ICMPExtension
    include Codec

    HEADER = 4
    VERSION = 2

    attr_accessor :version, :reserved, :checksum, :objects, :trailing

    def self.decode(b)
      raise ParseError, "ICMP extension structure: #{b.bytesize} octets, fewer than #{HEADER}" if b.bytesize < HEADER

      w, sum = b.unpack("nn")
      objects = []
      at = HEADER
      while at + ICMPExtensionObject::HEADER <= b.bytesize
        len = b.byteslice(at, 2).unpack1("n")
        break if len < ICMPExtensionObject::HEADER || at + len > b.bytesize

        objects << ICMPExtensionObject.decode(b.byteslice(at, len))
        at += len
      end
      { version: w >> 12, reserved: w & 0x0fff, checksum: sum, objects: objects,
        trailing: Codec.hex(b.byteslice(at..)) }
    end

    def assign(h)
      @version = h.fetch(:version, VERSION)
      @reserved = h.fetch(:reserved, 0)
      @checksum = h[:checksum]
      @objects = Array(h[:objects]).map { _1.is_a?(ICMPExtensionObject) ? _1 : ICMPExtensionObject.new(_1) }
      @trailing = Codec.octets(h[:trailing])
    end

    def encode = octets(@checksum || Codec.checksum(octets(0)))

    # RFC 4884 section 7: "An all-zero value means that no checksum was
    # transmitted." nil then, else whether it is right.
    def checksum_ok?
      return nil if @checksum&.zero?

      Codec.checksum(octets(@checksum || 0)).zero?
    end

    def computed_checksum = Codec.checksum(octets(0))

    def to_hash
      { version: @version, reserved: @reserved, checksum: @checksum || computed_checksum,
        objects: @objects.map(&:to_hash), trailing: Codec.hex(@trailing) }
    end

    def to_s = @objects.map(&:to_s).join(", ")

    def to_capture(offset = 0)
      sum = case checksum_ok?
            when nil then "none sent"
            when true then "correct"
            else format("wrong, should be 0x%04x", computed_checksum)
            end
      # The version is the first 4 bits, the reserved the next 12.
      kids = [Capture.field("version", offset, 1, @version, @version.to_s),
              Capture.field("reserved", offset, 2, @reserved, @reserved.to_s),
              Capture.field("checksum", offset + 2, 2, to_hash[:checksum], format("0x%04x (%s)", to_hash[:checksum], sum))]
      at = offset + HEADER
      @objects.each do |o|
        kids << o.to_capture(at)
        at += o.encode.bytesize
      end
      kids << Capture.field("trailing", at, @trailing.bytesize, Codec.hex(@trailing)) unless @trailing.empty?
      Capture.field("extension", offset, encode.bytesize, nil, to_s, children: kids)
    end

    private

    def octets(sum) = [(@version << 12) | @reserved, sum].pack("nn") + @objects.map(&:encode).join.b + @trailing
  end

  # One extension object (RFC 4884 section 8): length, Class-Num, C-Type
  # and its payload. The payload is kept as octets, and read as the three
  # classes release 1 knows:
  #
  # - 1, the MPLS label stack (RFC 4950 section 5), C-Type 1;
  # - 2, interface information (RFC 5837 section 4);
  # - 3, interface identification (RFC 8335 section 2.1).
  #
  # Build one from its octets, a Hash, or one of the class methods below.
  class ICMPExtensionObject
    include Codec

    HEADER = 4
    MPLS_STACK = 1
    INTERFACE_INFORMATION = 2
    INTERFACE_IDENTIFICATION = 3
    CLASSES = { MPLS_STACK => "MPLS label stack", INTERFACE_INFORMATION => "interface information",
                INTERFACE_IDENTIFICATION => "interface identification" }.freeze
    # RFC 5837 section 4.1: the role in the C-Type's two high bits.
    ROLES = ["incoming interface", "incoming sub-IP component", "outgoing interface", "next hop"].freeze
    # RFC 8335 section 2.1.
    IDENTIFY_BY = { 1 => "name", 2 => "index", 3 => "address" }.freeze

    attr_accessor :length, :class_num, :c_type, :payload

    def self.decode(b)
      raise ParseError, "ICMP extension object: #{b.bytesize} octets, fewer than #{HEADER}" if b.bytesize < HEADER

      len, cls, ct = b.unpack("nCC")
      { length: len, class_num: cls, c_type: ct, payload: Codec.hex(b.byteslice(HEADER..)) }
    end

    # RFC 4950 section 5: the stack as it arrived, C-Type 1.
    def self.mpls(entries)
      new(class_num: MPLS_STACK, c_type: 1, payload: entries.map { _1.is_a?(MPLS) ? _1 : MPLS.new(_1) }.map(&:encode).join.b)
    end

    # RFC 5837 section 4: the C-Type says which of ifIndex, address, name
    # and MTU follow, in that order.
    def self.interface_information(role: 0, ifindex: nil, address: nil, name: nil, mtu: nil)
      ct = (role << 6) | (ifindex ? 0x08 : 0) | (address ? 0x04 : 0) | (name ? 0x02 : 0) | (mtu ? 0x01 : 0)
      p = String.new(encoding: Encoding::BINARY)
      p << [ifindex].pack("N") if ifindex
      if address
        ip = IPAddr.new(address.to_s)
        p << [ip.ipv4? ? 1 : 2, 0].pack("nn") << ip.hton
      end
      if name
        n = name.b
        size = ((n.bytesize + 1 + 3) / 4) * 4
        p << [size].pack("C") << n << ("\x00".b * (size - 1 - n.bytesize))
      end
      p << [mtu].pack("N") if mtu
      new(class_num: INTERFACE_INFORMATION, c_type: ct, payload: p)
    end

    # RFC 8335 section 2.1: the probed interface by name, index or address.
    def self.interface_identification(name: nil, index: nil, address: nil)
      if name
        n = name.b
        new(class_num: INTERFACE_IDENTIFICATION, c_type: 1, payload: n + ("\x00".b * ((4 - (n.bytesize % 4)) % 4)))
      elsif index
        new(class_num: INTERFACE_IDENTIFICATION, c_type: 2, payload: [index].pack("N"))
      else
        ip = IPAddr.new(address.to_s)
        a = ip.hton
        new(class_num: INTERFACE_IDENTIFICATION, c_type: 3,
            payload: [ip.ipv4? ? 1 : 2, a.bytesize, 0].pack("nCC") + a + ("\x00".b * ((4 - (a.bytesize % 4)) % 4)))
      end
    end

    def assign(h)
      @length = h[:length]
      @class_num = h.fetch(:class_num, 0)
      @c_type = h.fetch(:c_type, 0)
      @payload = Codec.octets(h[:payload])
    end

    def encode = [@length || (HEADER + @payload.bytesize), @class_num, @c_type].pack("nCC") + @payload

    def class_name = CLASSES.fetch(@class_num, "class #{@class_num}")

    # The MPLS label stack entries, for class 1 C-Type 1, else nil.
    def labels
      return nil unless @class_num == MPLS_STACK && @c_type == 1

      (0...(@payload.bytesize / MPLS::SIZE)).map { MPLS.new(@payload.byteslice(_1 * MPLS::SIZE, MPLS::SIZE)) }
    end

    # Class 2 read as RFC 5837 section 4 lays it out:
    #   { role:, ifindex:, address:, name:, mtu:, short: }
    # Each piece the C-Type names and the payload holds; short is true when
    # the payload ends before a piece the C-Type names.
    def interface
      return nil unless @class_num == INTERFACE_INFORMATION

      out = { role: @c_type >> 6, short: false }
      at = 0
      if (@c_type & 0x08) != 0
        return out.merge(short: true) if at + 4 > @payload.bytesize

        out[:ifindex] = @payload.byteslice(at, 4).unpack1("N")
        at += 4
      end
      if (@c_type & 0x04) != 0
        return out.merge(short: true) if at + 4 > @payload.bytesize

        afi = @payload.byteslice(at, 2).unpack1("n")
        size = { 1 => 4, 2 => 16 }[afi]
        return out.merge(short: true, afi: afi) if size.nil? || at + 4 + size > @payload.bytesize

        out[:afi] = afi
        out[:address] = IPAddr.new_ntoh(@payload.byteslice(at + 4, size)).to_s
        at += 4 + size
      end
      if (@c_type & 0x02) != 0
        return out.merge(short: true) if at + 1 > @payload.bytesize

        n = @payload.getbyte(at)
        return out.merge(short: true) if n < 1 || at + n > @payload.bytesize

        out[:name_length] = n
        out[:name] = @payload.byteslice(at + 1, n - 1).delete("\x00").force_encoding(Encoding::UTF_8)
        at += n
      end
      if (@c_type & 0x01) != 0
        return out.merge(short: true) if at + 4 > @payload.bytesize

        out[:mtu] = @payload.byteslice(at, 4).unpack1("N")
      end
      out
    end

    # Class 3 read as RFC 8335 section 2.1 lays it out, else nil.
    def identification
      return nil unless @class_num == INTERFACE_IDENTIFICATION

      case @c_type
      when 1 then { by: "name", name: @payload.delete("\x00").force_encoding(Encoding::UTF_8) }
      when 2 then @payload.bytesize >= 4 ? { by: "index", index: @payload.unpack1("N") } : { by: "index", short: true }
      when 3
        return { by: "address", short: true } if @payload.bytesize < 4

        afi, len = @payload.unpack("nC")
        a = @payload.byteslice(4, len)
        addr = [1, 2].include?(afi) && a&.bytesize == len && [4, 16].include?(len) ? IPAddr.new_ntoh(a).to_s : Codec.hex(a)
        { by: "address", afi: afi, address_length: len, address: addr }
      else { by: "C-Type #{@c_type}" }
      end
    end

    def to_hash
      h = { length: @length || (HEADER + @payload.bytesize), class_num: @class_num, c_type: @c_type,
            payload: Codec.hex(@payload) }
      h[:labels] = labels.map(&:to_hash) if labels
      h[:interface] = interface if interface
      h[:identification] = identification if identification
      h
    end

    def to_s
      if labels then "MPLS #{MPLS.words(labels)}"
      elsif (i = interface)
        words = [i[:ifindex] && "index #{i[:ifindex]}", i[:address], i[:name] && "\"#{i[:name]}\"", i[:mtu] && "mtu #{i[:mtu]}"]
        "#{ROLES[i[:role]]}: #{words.compact.join(', ')}"
      elsif (i = identification) then "interface by #{i[:by]}: #{i[:name] || i[:index] || i[:address]}"
      else "#{class_name}, C-Type #{@c_type}"
      end
    end

    def to_capture(offset = 0)
      len = to_hash[:length]
      kids = [Capture.field("length", offset, 2, len, "#{len} octets"),
              Capture.field("class", offset + 2, 1, @class_num, "#{@class_num} #{class_name}"),
              Capture.field("C-Type", offset + 3, 1, @c_type, c_type_words)]
      p = offset + HEADER
      if labels
        labels.each_with_index { |e, i| kids << e.to_capture(p + (i * MPLS::SIZE)) }
      elsif interface || identification
        kids << Capture.field("payload", p, @payload.bytesize, Codec.hex(@payload), to_s)
      elsif !@payload.empty?
        kids << Capture.field("payload", p, @payload.bytesize, Codec.hex(@payload))
      end
      Capture.field(class_name, offset, encode.bytesize, nil, to_s, children: kids)
    end

    private

    def c_type_words
      return "#{@c_type}, #{IDENTIFY_BY.fetch(@c_type, 'unknown')}" if @class_num == INTERFACE_IDENTIFICATION
      return @c_type.to_s unless @class_num == INTERFACE_INFORMATION

      has = { 0x08 => "ifIndex", 0x04 => "address", 0x02 => "name", 0x01 => "MTU" }.select { |b, _| (@c_type & b) != 0 }.values
      "#{@c_type}, #{ROLES[@c_type >> 6]}#{has.empty? ? '' : ", with #{has.join(', ')}"}"
    end
  end
end
