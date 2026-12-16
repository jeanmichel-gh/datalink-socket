# frozen_string_literal: true

require "ipaddr"
require "datalink/codec"
require "datalink/capture/fields"

module Datalink
  # An IPv6 header (RFC 8200 section 3), thin: the fixed header, and what
  # follows as octets, extension headers included. Not an IP stack
  # (routescope docs/design/icmp.md, "The codec").
  #
  #   IPv6.new(src: "fd00::1", dst: "fd00::2", next_header: 58, payload: "8000...")
  #
  # payload_length left nil is the payload's size. A header parsed from
  # octets keeps every field as read.
  class IPv6
    include Codec

    HEADER = 40
    # RFC 8200 section 4: the extension headers walked to the upper layer,
    # each by its own length. Any other (ESP, an unknown one) ends the walk.
    HOP_BY_HOP = 0
    ROUTING = 43
    FRAGMENT = 44
    DESTINATION = 60
    NO_NEXT = 59
    EXTENSIONS = { HOP_BY_HOP => "Hop-by-Hop Options", ROUTING => "Routing", FRAGMENT => "Fragment",
                   DESTINATION => "Destination Options" }.freeze
    PROTOCOLS = { 6 => "TCP", 17 => "UDP", 58 => "ICMPv6", 59 => "No Next Header", 89 => "OSPF",
                  103 => "PIM", 50 => "ESP", 51 => "AH", 143 => "Ethernet" }.merge(EXTENSIONS).freeze

    attr_accessor :version, :traffic_class, :flow_label, :payload_length, :next_header, :hop_limit,
                  :src, :dst, :payload

    def self.decode(b)
      raise ParseError, "IPv6 header: #{b.bytesize} octets, fewer than #{HEADER}" if b.bytesize < HEADER

      w, plen, nh, hl = b.unpack("NnCC")
      { version: w >> 28, traffic_class: (w >> 20) & 0xff, flow_label: w & 0xfffff, payload_length: plen,
        next_header: nh, hop_limit: hl, src: IPAddr.new_ntoh(b.byteslice(8, 16)).to_s,
        dst: IPAddr.new_ntoh(b.byteslice(24, 16)).to_s, payload: Codec.hex(b.byteslice(HEADER..)) }
    end

    # The octets an IPv6 checksum covers before the upper-layer packet
    # (RFC 8200 section 8.1): source, destination, length, next header.
    def self.pseudo_header(src, dst, length, next_header)
      IPAddr.new(src.to_s).hton + IPAddr.new(dst.to_s).hton + [length, 0, next_header].pack("NnxC")
    end

    def assign(h)
      @version = h.fetch(:version, 6)
      @traffic_class = h.fetch(:traffic_class, 0)
      @flow_label = h.fetch(:flow_label, 0)
      @payload_length = h[:payload_length]
      @next_header = h.fetch(:next_header, NO_NEXT)
      @hop_limit = h.fetch(:hop_limit, 64)
      @src = h.fetch(:src, "::").to_s
      @dst = h.fetch(:dst, "::").to_s
      @payload = Codec.octets(h[:payload])
    end

    def encode
      [(@version << 28) | (@traffic_class << 20) | @flow_label, @payload_length || @payload.bytesize,
       @next_header, @hop_limit].pack("NnCC") + IPAddr.new(@src).hton + IPAddr.new(@dst).hton + @payload
    end

    def header_length = HEADER

    def to_hash
      { version: @version, traffic_class: @traffic_class, flow_label: @flow_label,
        payload_length: @payload_length || @payload.bytesize, next_header: @next_header, hop_limit: @hop_limit,
        src: @src, dst: @dst, payload: Codec.hex(@payload) }
    end

    # The extension headers from the payload's first octet to the upper
    # layer, as far as the octets go:
    #
    #   { headers: [[type, offset, length], ...], protocol:, offset:, unavailable: }
    #
    # offset is where the upper layer starts in the payload. protocol and
    # offset are nil, and unavailable says why, when the chain is cut
    # short, meets a header it does not walk, or a Fragment header with a
    # non-zero offset leaves no upper-layer header in this packet.
    def chain
      walk(@next_header, @payload)
    end

    # The Fragment header the chain meets, nil when it meets none (RFC 8200
    # section 4.5): what it carries, its offset in octets, whether more
    # fragments follow, and where it sits in the payload.
    #
    #   { next_header: 58, offset: 1448, more: false, id: 0xdb390d96, at: 0 }
    def fragment
      at = chain[:headers].find { _1[0] == FRAGMENT }&.at(1) or return nil
      v = @payload.byteslice(at + 2, 2).unpack1("n")
      { next_header: @payload.getbyte(at), offset: (v >> 3) * 8, more: v.odd?,
        id: @payload.byteslice(at + 4, 4).unpack1("N"), at: at }
    end

    def protocol_name(type = @next_header) = PROTOCOLS.fetch(type, "next header #{type}")

    def to_s = "IP6 #{@src} > #{@dst}"

    def to_capture(offset = 0)
      h = to_hash
      kids = [
        Capture.field("version", offset, 1, @version, @version.to_s),
        Capture.field("traffic class", offset, 2, @traffic_class,
                      format("0x%02x, DSCP %d, ECN %d", @traffic_class, @traffic_class >> 2, @traffic_class & 3)),
        Capture.field("flow label", offset + 1, 3, @flow_label, format("0x%05x", @flow_label)),
        Capture.field("payload length", offset + 4, 2, h[:payload_length], h[:payload_length].to_s),
        Capture.field("next header", offset + 6, 1, @next_header, "#{@next_header} #{protocol_name}"),
        Capture.field("hop limit", offset + 7, 1, @hop_limit, @hop_limit.to_s),
        Capture.field("source", offset + 8, 16, @src, @src),
        Capture.field("destination", offset + 24, 16, @dst, @dst)
      ]
      Capture.field("IPv6", offset, HEADER, nil, "#{@src} > #{@dst}", children: kids)
    end

    # The extension headers' fields, each placed after the fixed header.
    def extension_fields(offset = 0)
      chain[:headers].map do |type, at, len|
        o = offset + HEADER + at
        b = @payload.byteslice(at, len)
        kids = [Capture.field("next header", o, 1, b.getbyte(0), "#{b.getbyte(0)} #{protocol_name(b.getbyte(0))}")]
        show = nil
        if type == FRAGMENT
          v = b.byteslice(2, 2).unpack1("n")
          id = b.byteslice(4, 4).unpack1("N")
          kids << Capture.field("reserved", o + 1, 1, b.getbyte(1), b.getbyte(1).to_s)
          kids << Capture.field("fragment offset", o + 2, 2, v >> 3, "#{(v >> 3) * 8} octets#{', more' if v.odd?}")
          kids << Capture.field("identification", o + 4, 4, id, format("0x%08x", id))
          show = "at #{(v >> 3) * 8} octets#{', more follow' if v.odd?}"
        else
          kids << Capture.field("length", o + 1, 1, b.getbyte(1), "#{len} octets")
          kids << Capture.field("data", o + 2, len - 2, Codec.hex(b.byteslice(2..))) if len > 2
        end
        Capture.field(EXTENSIONS.fetch(type), o, len, nil, show, children: kids)
      end
    end

    private

    def walk(type, b)
      headers = []
      at = 0
      while EXTENSIONS.key?(type)
        return cut(headers, "the #{EXTENSIONS[type]} header is cut short") if at + 8 > b.bytesize && type == FRAGMENT
        return cut(headers, "the #{EXTENSIONS[type]} header is cut short") if at + 2 > b.bytesize

        len = type == FRAGMENT ? 8 : (b.getbyte(at + 1) + 1) * 8
        return cut(headers, "the #{EXTENSIONS[type]} header is cut short") if at + len > b.bytesize

        headers << [type, at, len]
        if type == FRAGMENT && (b.byteslice(at + 2, 2).unpack1("n") >> 3).positive?
          return cut(headers, "a fragment other than the first: no upper-layer header")
        end

        type = b.getbyte(at)
        at += len
      end
      return cut(headers, "next header #{type}, #{protocol_name(type)}, is not walked") if [50, 51].include?(type)

      { headers: headers, protocol: type, offset: at, unavailable: nil }
    end

    def cut(headers, why) = { headers: headers, protocol: nil, offset: nil, unavailable: why }
  end
end
