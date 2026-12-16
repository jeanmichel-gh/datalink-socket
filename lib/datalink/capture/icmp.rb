# frozen_string_literal: true

require "datalink/ether_type"
require "datalink/mpls"
require "datalink/ipv4"
require "datalink/ipv6"
require "datalink/icmp"
require "datalink/icmp6"
require "datalink/capture/fields"
require "datalink/capture/ethernet"

module Datalink
  module Capture
    # The MPLS EtherTypes: unicast, and multicast (RFC 5332).
    MPLS_TYPES = [EtherType::MPLS, 0x8848].freeze

    module_function

    # An MPLS label stack read from +b+ at +off+, placed at +offset+:
    #
    #   { field:, entries: [...], payload_offset:, words:, errors: [] }
    #
    # payload_offset is where the octets after the bottom of stack start,
    # in +b+; nil when the stack ends before its bottom.
    def mpls(b, off, offset = 0)
      entries, rest = MPLS.stack(b.byteslice(off..) || "".b)
      kids = entries.each_with_index.map { |e, i| e.to_capture(offset + off + (i * MPLS::SIZE)) }
      words = "MPLS #{MPLS.words(entries)}"
      field = Capture.field("MPLS", offset + off, entries.size * MPLS::SIZE, nil, MPLS.words(entries), children: kids)
      errors = rest ? [] : ["MPLS: the label stack ends at octet #{b.bytesize} before a label with the bottom of stack bit"]
      { field: field, entries: entries, payload_offset: rest && off + (entries.size * MPLS::SIZE), words: words,
        errors: errors }
    end

    # One frame dissected down to its ICMP or ICMPv6 message: Ethernet and
    # its VLAN tags, or the Linux cooked header; an MPLS label stack
    # (routescope docs/design/icmp.md, amendment 3); IPv4 or IPv6, with
    # IPv6's extension headers; then the message, by its codec's
    # to_capture. What does not parse becomes a "data" field and the
    # reason goes to errors; a frame never raises.
    #
    #   Capture::IcmpDissect.new(octets, link: "ethernet").to_h
    #   # => { summary:, length:, fields: [...], errors: [...] }
    class IcmpDissect
      # The message and the IP header it came in, for Validation.
      attr_reader :message, :ip

      def initialize(octets, link: "ethernet")
        @b = octets.b
        @fields = []
        @errors = []
        @words = []
        @message = nil
        type, off = link == "sll" ? cooked : ethernet
        network(type, off) if off
      end

      # Whether the frame held an ICMP or ICMPv6 message, whole or not.
      def icmp? = !@message.nil?

      def to_h
        { summary: @summary || (@words + ["not ICMP"]).join(" "), length: @b.bytesize, fields: @fields, errors: @errors }
      end

      private

      def f(...) = Capture.field(...)
      def u16(off) = @b.byteslice(off, 2).unpack1("n")

      def rest(off, name = "data")
        @fields << f(name, off, @b.bytesize - off, Capture.hex(@b.byteslice(off..))) if off < @b.bytesize
      end

      def ethernet
        if @b.bytesize < 14
          @errors << "Ethernet header: needs 14 octets, the frame has #{@b.bytesize}"
          rest(0)
          return [nil, nil]
        end
        head, _words, type, off = Capture.ethernet_header(@b, 0)
        @fields << head
        [type, off]
      end

      def cooked
        if @b.bytesize < 16
          @errors << "Linux cooked header: needs 16 octets, the frame has #{@b.bytesize}"
          rest(0)
          return [nil, nil]
        end
        kids = [f("packet type", 0, 2, u16(0)), f("link type", 2, 2, u16(2)), f("address length", 4, 2, u16(4)),
                f("address", 6, 8, Capture.hex(@b.byteslice(6, 8))),
                f("protocol", 14, 2, u16(14), format("0x%04x %s", u16(14), EtherType.name(u16(14))))]
        @fields << f("Linux cooked capture", 0, 16, nil, nil, children: kids)
        type = u16(14)
        off = 16
        while Capture::TAGS.include?(type) && off + 4 <= @b.bytesize
          @fields << f("VLAN", off, 4, nil, "VLAN #{u16(off) & 0x0fff}")
          type = u16(off + 2)
          off += 4
        end
        [type, off]
      end

      def network(type, off)
        if MPLS_TYPES.include?(type)
          m = Capture.mpls(@b, off)
          @fields << m[:field]
          @errors.concat(m[:errors])
          @words << m[:words]
          return rest(off + (m[:entries].size * MPLS::SIZE)) unless m[:payload_offset]

          off = m[:payload_offset]
          # RFC 3032 says nothing of what follows the bottom label; the
          # kernel and tcpdump read the first nibble, and so does this.
          type = { 4 => EtherType::IPV4, 6 => EtherType::IPV6 }[(@b.getbyte(off) || 0) >> 4]
        end
        case type
        when EtherType::IPV4 then ipv4(off)
        when EtherType::IPV6 then ipv6(off)
        else
          @errors << (type ? format("ethertype 0x%04x is not IPv4, IPv6 or MPLS", type) : "after the labels: neither IPv4 nor IPv6")
          rest(off)
        end
      end

      def ipv4(off)
        ip = @ip = IPv4.new(@b.byteslice(off..))
        @fields << ip.to_capture(off)
        @words << ip.to_s
        hl = ip.header_length
        stop = [off + ip.to_hash[:total_length], @b.bytesize].min
        if ip.protocol != 1 || !ip.first_fragment?
          @errors << (ip.protocol == 1 ? "a fragment other than the first: no ICMP header" : "IP protocol #{ip.protocol} is not ICMP")
          rest(off + hl)
          return
        end
        read_message(ICMP, off + hl, stop, nil)
      rescue ParseError => e
        @errors << e.message
        rest(off)
      end

      def ipv6(off)
        ip = @ip = IPv6.new(@b.byteslice(off..))
        @fields << ip.to_capture(off)
        @fields.concat(ip.extension_fields(off))
        @words << ip.to_s
        c = ip.chain
        stop = [off + IPv6::HEADER + ip.to_hash[:payload_length], @b.bytesize].min
        unless c[:protocol] == ICMP6::NEXT_HEADER
          @errors << (c[:unavailable] || "next header #{c[:protocol]} is not ICMPv6")
          rest(off + IPv6::HEADER + (c[:headers].last ? c[:headers].last[1] + c[:headers].last[2] : 0))
          return
        end
        read_message(ICMP6, off + IPv6::HEADER + c[:offset], stop, { src: ip.src, dst: ip.dst })
      rescue ParseError => e
        @errors << e.message
        rest(off)
      end

      # The message from +at+ to +stop+, where the IP length says it ends;
      # what follows, Ethernet's padding to 60 octets, is "padding".
      def read_message(klass, at, stop, context)
        stop = @b.bytesize if stop < at
        @message = klass.new(@b.byteslice(at, stop - at))
        @fields << @message.to_capture(at, **(context || {}))
        # tcpdump drops the word ICMP before a v4 message cut in its header.
        lead = klass == ICMP ? (@message.truncated? ? "" : "ICMP") : "ICMP6,"
        @summary = "#{@words.join(' ')}: #{lead} #{@message}"
        rest(stop, "padding")
      rescue ParseError => e
        @errors << e.message
        @summary = "#{@words.join(' ')}: #{klass == ICMP ? ' [|icmp]' : 'ICMP6, [|icmp6]'}"
        rest(at)
      end
    end
  end
end
