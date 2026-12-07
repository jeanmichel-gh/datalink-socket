# frozen_string_literal: true

require "datalink/ether_type"
require "datalink/capture/fields"

module Datalink
  # An Ethernet frame's fields for a capture, wherever the frame sits:
  # on the wire, or inside another packet, as the customer's frame inside
  # a VXLAN, MPLS or SRv6 packet (routescope docs/design/vtep-capture.md).
  #
  # Plain Ruby on octets: no socket, no privilege.
  module Capture
    # tcpdump 4.99.6's names for the EtherTypes datalink-socket knows,
    # measured with tcpdump -e on frames datalink-socket built. tcpdump
    # calls any other "Unknown".
    TCPDUMP_NAMES = {
      EtherType::IPV4 => "IPv4",
      EtherType::ARP => "ARP",
      EtherType::RARP => "Reverse ARP",
      EtherType::APPLETALK => "Appletalk",
      EtherType::AARP => "Appletalk ARP",
      EtherType::VLAN => "802.1Q",
      EtherType::IPV6 => "IPv6",
      EtherType::MPLS => "MPLS unicast",
      EtherType::LLDP => "LLDP",
      EtherType::QINQ => "802.1Q-QinQ"
    }.freeze

    TAGS = [EtherType::VLAN, EtherType::QINQ].freeze
    RESOLUTION = [EtherType::ARP, EtherType::RARP].freeze
    # Below this, the type field is an IEEE 802.3 length.
    MIN_ETHER_TYPE = 0x0600

    module_function

    # An Ethernet frame read from +octets+ (the frame alone, from its first
    # octet), placed at +offset+ in what was captured. The header with its
    # VLAN tags, then the payload: ARP and RARP read by
    # address_resolution and followed by any padding, anything else one
    # "data" field for the caller to read further. A frame never raises:
    # what is cut short is a "data" field and an error.
    #
    #   { fields: [...], summary:, errors: [], ether_type:, payload_offset:, resolution: }
    #
    # summary is tcpdump -e's words for the header. resolution is the ARP
    # or RARP packet's summary, or nil. ether_type is the last type field
    # (an 802.3 length when below 0x0600), and payload_offset where the
    # payload starts, from +offset+; both nil when the header is cut short.
    def ethernet(octets, offset = 0)
      b = octets.b
      if b.bytesize < 14
        return { fields: rest(b, 0, offset, "data"), summary: "Ethernet, truncated", ether_type: nil,
                 errors: ["Ethernet header: needs 14 octets, the frame has #{b.bytesize}"], payload_offset: nil,
                 resolution: nil }
      end

      head, words, type, off = ethernet_header(b, offset)
      payload = ether_payload(b, type, off, offset)
      { fields: [head, *payload[:fields]], summary: words, errors: payload[:errors], ether_type: type,
        payload_offset: offset + off, resolution: payload[:resolution] }
    end

    # The header of a frame of 14 octets or more: its field, tcpdump's
    # words for it, its last type field and where its payload starts.
    def ethernet_header(b, offset)
      src = mac(b.byteslice(6, 6))
      dst = mac(b.byteslice(0, 6))
      kids = [field("destination", offset, 6, hex(b.byteslice(0, 6)), dst),
              field("source", offset + 6, 6, hex(b.byteslice(6, 6)), src)]
      off = 12
      tags = []
      while TAGS.include?(u16(b, off)) && off + 6 <= b.bytesize
        tci = u16(b, off + 2)
        kids << field("VLAN tag", offset + off, 4, hex(b.byteslice(off, 4)), "VLAN #{tci & 0x0fff}")
        tags << format("vlan %d, p %d, %s", tci & 0x0fff, tci >> 13, type_name(u16(b, off + 4)))
        off += 4
      end
      type = u16(b, off)
      kids << type_field(type, offset + off)
      [field("Ethernet", offset, off + 2, nil, "#{src} > #{dst}", children: kids), summary_words(b, src, dst, tags),
       type, off + 2]
    end

    # The type field: an EtherType, or below 0x0600 an 802.3 length.
    def type_field(type, at)
      return field("length", at, 2, type, "#{type} (802.3)") if type < MIN_ETHER_TYPE

      field("ethertype", at, 2, type, format("0x%04x %s", type, EtherType.name(type)))
    end

    # tcpdump -e's words for a frame's header: "SRC > DST, ethertype IPv4
    # (0x0800), length 98", then ": vlan 100, p 0, ethertype ARP (0x0806)"
    # for each tag, or "SRC > DST, 802.3, length 43", where 802.3's length
    # is its length field's.
    def summary_words(b, src, dst, tags)
      first = u16(b, 12)
      line = if first < MIN_ETHER_TYPE then "#{src} > #{dst}, 802.3, length #{first}"
             else "#{src} > #{dst}, #{type_name(first)}, length #{b.bytesize}"
             end
      tags.empty? ? line : "#{line}: #{tags.join(', ')}"
    end

    # What follows the type field at +off+ in +b+, the frame placed at
    # +offset+: ARP or RARP and its padding, or one "data" field.
    #
    #   { fields: [...], errors: [], resolution: }
    def ether_payload(b, type, off, offset)
      return { fields: rest(b, off, offset, "data"), errors: [], resolution: nil } unless RESOLUTION.include?(type)

      r = address_resolution(b.byteslice(off..), offset + off, type)
      # Ethernet pads a frame to 60 octets: what follows the packet.
      { fields: [r[:field], *rest(b, off + r[:field][:length], offset, "padding")],
        errors: r[:errors], resolution: r[:summary] }
    end

    # "ethertype IPv4 (0x0800)", in tcpdump's words.
    def type_name(type) = format("ethertype %s (0x%04x)", TCPDUMP_NAMES.fetch(type, "Unknown"), type)

    def u16(b, off) = b.byteslice(off, 2).unpack1("n")

    # The octets of +b+ from +off+, as one field named +name+, or none.
    def rest(b, off, offset, name)
      off < b.bytesize ? [field(name, offset + off, b.bytesize - off, hex(b.byteslice(off..)))] : []
    end
  end
end
