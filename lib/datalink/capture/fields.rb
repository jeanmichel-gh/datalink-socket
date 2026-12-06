# frozen_string_literal: true

require "datalink/ether_type"

module Datalink
  # A packet's fields for a capture, in the shape routescope's packet
  # pane reads, and bfd4r, ospfv2 and isis print (routescope
  # docs/design/arp-capture.md):
  #
  #   { name:, offset:, length:, value:, show:, children: }
  #
  # offset and length are in octets from the start of the frame. value is
  # what the wire holds: an Integer, or the octets as hex. show is the
  # text for a person. Keys with no value are left out.
  #
  # Plain Ruby on octets: no socket, no privilege.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets) = octets.unpack1("H*")

    def mac(octets) = octets.unpack("C*").map { format("%02x", _1) }.join(":")

    # The opcodes by their name in tcpdump 4.99's lines. RFC 826 defines 1
    # and 2; RFC 903 adds 3 and 4 for RARP, and gives 1 and 2 under RARP's
    # EtherType ARP's meaning.
    OPCODES = { 1 => "Request", 2 => "Reply", 3 => "Reverse Request", 4 => "Reverse Reply" }.freeze
    DEFINED = { EtherType::ARP => [1, 2], EtherType::RARP => [1, 2, 3, 4] }.freeze
    HEADER = 8

    # An ARP or RARP packet read from +octets+ (the packet alone, from its
    # first octet), placed at +offset+ in the frame. Read as the wire has
    # it: the addresses are as long as hln and pln say, so a packet that is
    # not Ethernet and IPv4 is still shown, with an error.
    #
    #   { field:, summary:, errors: [] }
    def address_resolution(octets, offset, ether_type)
      b = octets.b
      kind = ether_type == EtherType::RARP ? "RARP" : "ARP"
      errors = []
      if b.bytesize < HEADER
        errors << "#{kind}: #{b.bytesize} octets, shorter than its 8-octet header"
        return { field: field("truncated", offset, b.bytesize, hex(b)), summary: "#{kind}, truncated", errors: errors }
      end

      htype, ptype, hln, pln, op = b.unpack("nnCCn")
      kids = [
        field("hardware type", offset, 2, htype, htype == 1 ? "1 Ethernet" : htype.to_s),
        field("protocol type", offset + 2, 2, ptype, format("0x%04x %s", ptype, EtherType.name(ptype))),
        field("hardware address length", offset + 4, 1, hln, hln.to_s),
        field("protocol address length", offset + 5, 1, pln, pln.to_s),
        field("opcode", offset + 6, 2, op, "#{op} #{OPCODES.fetch(op, 'unknown')}")
      ]
      unless htype == 1 && ptype == EtherType::IPV4 && hln == 6 && pln == 4
        errors << format("%s: hardware type %d, protocol type 0x%04x, lengths %d and %d; " \
                         "only Ethernet (6) and IPv4 (4) are read as addresses", kind, htype, ptype, hln, pln)
      end
      errors << "#{kind}: opcode #{op} is not defined for #{kind}" unless DEFINED.fetch(ether_type).include?(op)

      size = HEADER + (2 * hln) + (2 * pln)
      at = HEADER
      addr = {}
      [["sender hardware address", hln, :sha], ["sender protocol address", pln, :spa],
       ["target hardware address", hln, :tha], ["target protocol address", pln, :tpa]].each do |name, len, key|
        break if at + len > b.bytesize

        o = b.byteslice(at, len)
        addr[key] = show = address(o, key.to_s.end_with?("ha") ? hln == 6 : pln == 4 && ptype == EtherType::IPV4, key)
        kids << field(name, offset + at, len, hex(o), show)
        at += len
      end
      if at < size
        errors << "#{kind}: #{b.bytesize} octets, its addresses need #{size}"
        kids << field("truncated", offset + at, b.bytesize - at, hex(b.byteslice(at..))) if at < b.bytesize
      end
      summary = if at < size then "#{kind}, #{OPCODES.fetch(op, "opcode #{op}")}, truncated"
                else "#{kind}, #{summary(op, addr)}"
                end
      summary += " (gratuitous)" if at >= size && [1, 2].include?(op) && addr[:spa] == addr[:tpa]
      { field: field(kind, offset, [size, b.bytesize].min, nil, summary.delete_prefix("#{kind}, "), children: kids),
        summary: summary, errors: errors }
    end

    def address(octets, known, key)
      return hex(octets) unless known

      key.to_s.end_with?("ha") ? mac(octets) : octets.unpack("C4").join(".")
    end

    # tcpdump 4.99.6's words, measured on frames datalink-socket built.
    # tcpdump marks no gratuitous ARP; " (gratuitous)" is ours.
    def summary(op, a)
      case op
      when 1 then "Request who-has #{a[:tpa]} tell #{a[:spa]}"
      when 2 then "Reply #{a[:spa]} is-at #{a[:sha]}"
      when 3 then "Reverse Request who-is #{a[:tha]} tell #{a[:sha]}"
      when 4 then "Reverse Reply #{a[:tha]} at #{a[:tpa]}"
      else "opcode #{op}"
      end
    end
  end
end
