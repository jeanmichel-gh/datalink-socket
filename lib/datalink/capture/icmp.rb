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
    # reason goes to errors; a frame never raises. A fragment other than
    # the first holds no ICMP header: a valid frame, with tcpdump's words
    # and its octets as a "fragment" field, and no error.
    #
    #   Capture::IcmpDissect.new(octets, link: "ethernet").to_h
    #   # => { summary:, length:, fields: [...], errors: [...] }
    class IcmpDissect
      # The message and the IP header it came in, for Validation.
      attr_reader :message, :ip
      # The frame's IP fragment, nil when it is whole: { offset:, more:, id: },
      # the offset in octets (RFC 791 section 3.1, RFC 8200 section 4.5).
      attr_reader :fragment

      def initialize(octets, link: "ethernet")
        @b = octets.b
        @fields = []
        @errors = []
        @words = []
        @message = nil
        @fragment = nil
        @later_fragment = false
        type, off = link == "sll" ? cooked : ethernet
        network(type, off) if off
      end

      # Whether the frame held an ICMP or ICMPv6 message, whole or not, or
      # a fragment of one past the first.
      def icmp? = !@message.nil? || @later_fragment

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
        if ip.protocol != 1
          @errors << "IP protocol #{ip.protocol} is not ICMP"
          rest(off + hl)
          return
        end
        @fragment = { offset: ip.fragment_offset * 8, more: ip.mf?, id: ip.id } if ip.mf? || !ip.first_fragment?
        # tcpdump -n: "IP 10.1.1.10 > 10.2.2.10: ip-proto-1".
        return later_fragment(off + hl, stop, ip.fragment_offset * 8, "ip-proto-1") unless ip.first_fragment?

        read_message(ICMP, off + hl, stop, ip.mf? ? { fragment: true } : {})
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
        frag = ip.fragment
        words = nil
        if frag&.dig(:next_header) == ICMP6::NEXT_HEADER
          @fragment = frag.slice(:offset, :more, :id)
          # tcpdump's "frag (OFFSET|LENGTH)", the length the octets after
          # the Fragment header, by the payload length.
          at = off + IPv6::HEADER + frag[:at] + 8
          words = "frag (#{frag[:offset]}|#{ip.to_hash[:payload_length] - frag[:at] - 8})"
          return later_fragment(at, stop, frag[:offset], words) if frag[:offset].positive?
        end
        unless c[:protocol] == ICMP6::NEXT_HEADER
          @errors << (c[:unavailable] || "next header #{c[:protocol]} is not ICMPv6")
          rest(off + IPv6::HEADER + (c[:headers].last ? c[:headers].last[1] + c[:headers].last[2] : 0))
          return
        end
        context = { src: ip.src, dst: ip.dst, fragment: frag&.dig(:more) }
        read_message(ICMP6, off + IPv6::HEADER + c[:offset], stop, context, lead: words && "#{words} ")
      rescue ParseError => e
        @errors << e.message
        rest(off)
      end

      # The message from +at+ to +stop+, where the IP length says it ends;
      # what follows, Ethernet's padding to 60 octets, is "padding".
      # context goes to to_capture: IPv6's addresses, and fragment: true
      # when more fragments follow. lead: words tcpdump puts before the
      # message, an IPv6 first fragment's "frag (0|1448) ".
      def read_message(klass, at, stop, context, lead: nil)
        stop = @b.bytesize if stop < at
        @message = klass.new(@b.byteslice(at, stop - at))
        @fields << @message.to_capture(at, **context)
        # tcpdump drops the word ICMP before a v4 message cut in its header.
        name = klass == ICMP ? (@message.truncated? ? "" : "ICMP") : "ICMP6,"
        @summary = "#{@words.join(' ')}: #{lead}#{name} #{@message}"
        rest(stop, "padding")
      rescue ParseError => e
        @errors << e.message
        @summary = "#{@words.join(' ')}: #{lead}#{klass == ICMP ? ' [|icmp]' : 'ICMP6, [|icmp6]'}"
        rest(at)
      end

      # A fragment other than the first (RFC 791 section 2.3, RFC 8200
      # section 4.5): octets of the message from +offset+ on, and no ICMP
      # header to read. A valid fragment, so no error: tcpdump's +words+,
      # and the octets as one field that says where they sit.
      def later_fragment(at, stop, offset, words)
        @later_fragment = true
        stop = at if stop < at
        n = stop - at
        name = @ip.is_a?(IPv6) ? "ICMPv6" : "ICMP"
        if n.positive?
          @fields << f("fragment", at, n, Capture.hex(@b.byteslice(at, n)),
                       "octets #{offset} to #{offset + n - 1} of the #{name} message")
        end
        @summary = "#{@words.join(' ')}: #{words}"
        rest(stop, "padding")
      end
    end
  end
end
