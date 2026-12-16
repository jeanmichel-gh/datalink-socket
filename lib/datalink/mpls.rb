# frozen_string_literal: true

require "datalink/codec"
require "datalink/capture/fields"

module Datalink
  # One MPLS label stack entry (RFC 3032 section 2.1): a 20-bit label, 3
  # bits of traffic class (RFC 5462 renamed EXP), the bottom of stack
  # bit, and an 8-bit TTL, four octets.
  #
  #   MPLS.new(label: 17003, ttl: 63)
  #   MPLS.stack(octets)     # => [[entry, ...], octets after the bottom]
  #
  # A labelled frame (EtherType 0x8847) carries the stack before its
  # payload; an ICMP error's label stack object (RFC 4950) carries the one
  # a packet arrived with. routescope docs/design/icmp.md, amendment 3.
  class MPLS
    include Codec

    SIZE = 4

    attr_accessor :label, :tc, :bottom, :ttl

    def self.decode(b)
      raise ParseError, "MPLS label stack entry: #{b.bytesize} octets, fewer than #{SIZE}" if b.bytesize < SIZE

      w = b.unpack1("N")
      { label: w >> 12, tc: (w >> 9) & 0b111, bottom: ((w >> 8) & 1) == 1, ttl: w & 0xff }
    end

    # The entries from the front of +octets+ to the first with the bottom
    # of stack bit, and what follows it. A stack that ends before its
    # bottom returns what it read and nil, and the caller says so.
    def self.stack(octets)
      b = octets.b
      entries = []
      at = 0
      while at + SIZE <= b.bytesize
        e = new(b.byteslice(at, SIZE))
        entries << e
        at += SIZE
        return [entries, b.byteslice(at..)] if e.bottom
      end
      [entries, nil]
    end

    # tcpdump's words for a stack: "(label 17003, tc 0, ttl 63) (label 16, tc 0, [S], ttl 63)".
    def self.words(entries) = entries.map(&:to_s).join(" ")

    def assign(h)
      @label = h.fetch(:label, 0)
      @tc = h.fetch(:tc, 0)
      @bottom = h.fetch(:bottom, false) ? true : false
      @ttl = h.fetch(:ttl, 64)
    end

    def encode = [(@label << 12) | (@tc << 9) | ((@bottom ? 1 : 0) << 8) | @ttl].pack("N")

    def to_hash = { label: @label, tc: @tc, bottom: @bottom, ttl: @ttl }

    def to_s = "(label #{@label}, tc #{@tc}, #{'[S], ' if @bottom}ttl #{@ttl})"

    # The entry's fields at +offset+. The label is 20 bits, so its field
    # covers the three octets it starts in.
    def to_capture(offset = 0)
      Capture.field("label", offset, SIZE, @label, to_s.delete_prefix("(label ").delete_suffix(")"), children: [
                      Capture.field("label", offset, 3, @label, @label.to_s),
                      Capture.field("traffic class", offset + 2, 1, @tc, @tc.to_s),
                      Capture.field("bottom of stack", offset + 2, 1, @bottom ? 1 : 0, @bottom ? "1, the last" : "0"),
                      Capture.field("time to live", offset + 3, 1, @ttl, @ttl.to_s)
                    ])
    end
  end
end
