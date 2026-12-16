# frozen_string_literal: true

require "ipaddr"
require "datalink/codec"
require "datalink/capture/fields"

module Datalink
  # An IPv4 header (RFC 791 section 3.1), thin: the fields an ICMP error
  # quotes and a path-MTU test needs, and what follows as octets. Not an
  # IP stack (routescope docs/design/icmp.md, "The codec").
  #
  #   IPv4.new(src: "10.0.0.1", dst: "10.0.0.2", protocol: 1, payload: "0800...")
  #
  # A field left nil is worked out by encode: the header length from the
  # options, the total length from the payload, the checksum. A header
  # parsed from octets keeps every field as read, a wrong checksum or a
  # total length that disagrees with the octets included, so encode gives
  # the octets back.
  class IPv4
    include Codec

    MIN_HEADER = 20
    PROTOCOLS = { 1 => "ICMP", 2 => "IGMP", 6 => "TCP", 17 => "UDP", 41 => "IPv6", 47 => "GRE",
                  58 => "ICMPv6", 89 => "OSPF", 103 => "PIM", 112 => "VRRP", 132 => "SCTP" }.freeze
    DF = 0b010
    MF = 0b001

    attr_accessor :version, :ihl, :tos, :total_length, :id, :flags, :fragment_offset, :ttl,
                  :protocol, :checksum, :src, :dst, :options, :payload

    # A header needs its 20 fixed octets; past them, what is there is kept
    # as read, so a quote cut inside its options is still a header.
    def self.decode(b)
      raise ParseError, "IPv4 header: #{b.bytesize} octets, fewer than #{MIN_HEADER}" if b.bytesize < MIN_HEADER

      vihl, tos, len, id, ff, ttl, proto, sum = b.unpack("CCnnnCCn")
      ihl = vihl & 0x0f
      head = [ihl * 4, MIN_HEADER].max
      { version: vihl >> 4, ihl: ihl, tos: tos, total_length: len, id: id, flags: ff >> 13,
        fragment_offset: ff & 0x1fff, ttl: ttl, protocol: proto, checksum: sum,
        src: IPAddr.new_ntoh(b.byteslice(12, 4)).to_s, dst: IPAddr.new_ntoh(b.byteslice(16, 4)).to_s,
        options: Codec.hex(b.byteslice(MIN_HEADER, head - MIN_HEADER)),
        payload: Codec.hex(b.byteslice(head..)) }
    end

    def assign(h)
      @version = h.fetch(:version, 4)
      @ihl = h[:ihl]
      @tos = h.fetch(:tos, 0)
      @total_length = h[:total_length]
      @id = h.fetch(:id, 0)
      @flags = h.fetch(:flags, 0)
      @fragment_offset = h.fetch(:fragment_offset, 0)
      @ttl = h.fetch(:ttl, 64)
      @protocol = h.fetch(:protocol, 0)
      @checksum = h[:checksum]
      @src = h.fetch(:src, "0.0.0.0").to_s
      @dst = h.fetch(:dst, "0.0.0.0").to_s
      @options = Codec.octets(h[:options])
      @payload = Codec.octets(h[:payload])
    end

    def encode
      head = header(checksum || Codec.checksum(header(0)))
      head + @payload
    end

    # The header's octets with +sum+ in its checksum field.
    def header(sum)
      ihl = @ihl || ((MIN_HEADER + @options.bytesize + 3) / 4)
      len = @total_length || (MIN_HEADER + @options.bytesize + @payload.bytesize)
      [(@version << 4) | ihl, @tos, len, @id, (@flags << 13) | @fragment_offset, @ttl, @protocol, sum].pack("CCnnnCCn") +
        IPAddr.new(@src).hton + IPAddr.new(@dst).hton + @options
    end

    def header_length = header(0).bytesize

    # Whether the checksum field holds RFC 791's checksum over the header.
    def checksum_ok? = Codec.checksum(header(checksum || computed_checksum)).zero?

    def computed_checksum = Codec.checksum(header(0))

    def df? = (@flags & DF) != 0
    def mf? = (@flags & MF) != 0

    # A fragment other than the first carries no transport header.
    def first_fragment? = @fragment_offset.zero?

    def protocol_name = PROTOCOLS.fetch(@protocol, "protocol #{@protocol}")

    def to_hash
      { version: @version, ihl: @ihl || ((MIN_HEADER + @options.bytesize + 3) / 4), tos: @tos,
        total_length: @total_length || (header_length + @payload.bytesize), id: @id, flags: @flags,
        fragment_offset: @fragment_offset, ttl: @ttl, protocol: @protocol,
        checksum: @checksum || computed_checksum, src: @src, dst: @dst,
        options: Codec.hex(@options), payload: Codec.hex(@payload) }
    end

    # tcpdump -n's words for the addresses: "IP 10.0.0.10 > 10.0.2.1".
    def to_s = "IP #{@src} > #{@dst}"

    # tcpdump -v's words for the header, as it prints a quoted one.
    def to_verbose
      flags = [("DF" if df?), ("+" if mf?)].compact
      format("IP (tos 0x%x, ttl %d, id %d, offset %d, flags [%s], proto %s (%d), length %d)",
             @tos, @ttl, @id, @fragment_offset * 8, flags.empty? ? "none" : flags.join, protocol_name,
             @protocol, to_hash[:total_length])
    end

    # The header's fields, placed at +offset+ in what was captured. The
    # payload is the caller's to read.
    def to_capture(offset = 0)
      h = to_hash
      len = header_length
      sum = checksum_ok? ? "correct" : format("wrong, should be 0x%04x", computed_checksum)
      kids = [
        Capture.field("version", offset, 1, @version, @version.to_s),
        Capture.field("header length", offset, 1, h[:ihl], "#{h[:ihl] * 4} octets (#{h[:ihl]})"),
        Capture.field("type of service", offset + 1, 1, @tos, format("0x%02x, DSCP %d, ECN %d", @tos, @tos >> 2, @tos & 3)),
        Capture.field("total length", offset + 2, 2, h[:total_length], h[:total_length].to_s),
        Capture.field("identification", offset + 4, 2, @id, format("0x%04x (%d)", @id, @id)),
        Capture.field("flags", offset + 6, 1, @flags, flag_words),
        Capture.field("fragment offset", offset + 6, 2, @fragment_offset, "#{@fragment_offset * 8} octets"),
        Capture.field("time to live", offset + 8, 1, @ttl, @ttl.to_s),
        Capture.field("protocol", offset + 9, 1, @protocol, "#{@protocol} #{protocol_name}"),
        Capture.field("header checksum", offset + 10, 2, h[:checksum], format("0x%04x (%s)", h[:checksum], sum)),
        Capture.field("source", offset + 12, 4, @src, @src),
        Capture.field("destination", offset + 16, 4, @dst, @dst)
      ]
      kids << Capture.field("options", offset + MIN_HEADER, @options.bytesize, Codec.hex(@options)) unless @options.empty?
      Capture.field("IPv4", offset, len, nil, "#{@src} > #{@dst}#{fragment_words}", children: kids)
    end

    private

    # ", fragment at 1376 octets" and ", more fragments" when it is one.
    def fragment_words
      return "" if first_fragment? && !mf?

      ", fragment at #{@fragment_offset * 8} octets#{', more follow' if mf?}"
    end

    def flag_words
      words = [("reserved" if (@flags & 0b100) != 0), ("DF" if df?), ("MF" if mf?)].compact
      words.empty? ? "none" : words.join(", ")
    end
  end
end
