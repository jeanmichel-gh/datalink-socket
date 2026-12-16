# frozen_string_literal: true

require "ipaddr"
require "socket"
require "datalink/codec"
require "datalink/ipv4"
require "datalink/ipv6"
require "datalink/icmp/extension"
require "datalink/capture/fields"

module Datalink
  # What ICMP and ICMP6 share: a message is a type, a code, a checksum,
  # four octets whose meaning the type gives, and a body. Each subclass
  # names its types in tables:
  #
  # - REST: the four octets after the checksum, as [name, bits, kind]
  #   fields, kind :int (the default), :bool, :addr4 or :hex. Every bit is
  #   named, unused ones too, so a message parsed from octets encodes back
  #   to them.
  # - BODY: what follows: :data (octets), :error (the original datagram,
  #   then an extension structure when EXTENDABLE and its length field is
  #   set), :extension (a structure alone, RFC 8335), :timestamps, or :nd
  #   (fixed fields, then the options as octets).
  #
  # A type not in the tables keeps its four octets as +rest+ and its body
  # as +data+, and round-trips.
  class ICMPMessage
    include Codec

    HEADER = 8
    # The body's fields that are octets, hex in a Hash.
    OCTETS = %i[data original options extension_octets].freeze
    REST_NAMES = { id: "identifier", seq: "sequence number", unused2: "unused", gateway: "gateway address",
                   mtu: "MTU", length: "length", hop_limit: "current hop limit", lifetime: "router lifetime" }.freeze

    attr_reader :type, :code, :checksum, :fields, :body

    def self.decode(b)
      raise ParseError, "#{self::NAME}: #{b.bytesize} octets, fewer than its 4-octet header" if b.bytesize < 4

      type, code, sum = b.unpack("CCn")
      h = { type: type, code: code, checksum: sum }
      rest = b.byteslice(4, 4)
      return h.merge(rest: Codec.hex(rest), truncated: true) if rest.bytesize < 4

      h.merge!(unpack_rest(layout(type), rest))
      h.merge(decode_body(type, b.byteslice(HEADER..), h))
    end

    def self.layout(type) = self::REST.fetch(type, [[:rest, 32, :hex]])

    def self.body_kind(type) = self::BODY.fetch(type, :data)

    def self.unpack_rest(layout, rest)
      w = rest.unpack1("N")
      shift = 32
      layout.to_h do |name, bits, kind|
        shift -= bits
        v = (w >> shift) & ((1 << bits) - 1)
        [name, case kind
               when :bool then v == 1
               when :addr4 then IPAddr.new(v, ::Socket::AF_INET).to_s
               when :hex then Codec.hex(rest)
               else v
               end]
      end
    end

    def self.decode_body(type, b, head)
      case body_kind(type)
      when :error then error_body(type, b, head)
      when :extension then extension_body(b)
      when :timestamps
        return { data: Codec.hex(b) } if b.bytesize < 12

        o, r, t = b.unpack("NNN")
        { originate: o, receive: r, transmit: t, data: Codec.hex(b.byteslice(12..)) }
      when :nd then nd_body(type, b)
      else { data: Codec.hex(b) }
      end
    end

    # RFC 4884 section 5.4: a length of zero means no extension, so the
    # whole body is the original datagram. A length past the body leaves
    # the body as the datagram, and Validation says so.
    def self.error_body(type, b, head)
      len = head[:length].to_i
      return { original: Codec.hex(b) } unless self::EXTENDABLE.include?(type) && len.positive?

      cut = len * self::UNIT
      return { original: Codec.hex(b) } if cut >= b.bytesize

      { original: Codec.hex(b.byteslice(0, cut)) }.merge(extension_body(b.byteslice(cut..)))
    end

    def self.extension_body(b)
      return {} if b.empty?
      return { extension_octets: Codec.hex(b) } if b.bytesize < ICMPExtension::HEADER

      { extension: ICMPExtension.decode(b) }
    end

    def self.nd_body(type, b)
      fixed = self::ND_FIXED.fetch(type, [])
      size = fixed.sum { _2 / 8 }
      return { options: Codec.hex(b), short: true } if b.bytesize < size && !fixed.empty?

      at = 0
      h = fixed.to_h do |name, bits, kind|
        o = b.byteslice(at, bits / 8)
        at += bits / 8
        [name, kind == :addr6 ? IPAddr.new_ntoh(o).to_s : o.unpack1("N")]
      end
      h.merge(options: Codec.hex(b.byteslice(at..)))
    end

    def assign(h)
      @type = h.fetch(:type)
      @code = h.fetch(:code, 0)
      @checksum = h[:checksum]
      @truncated = h[:truncated] ? true : false
      lay = self.class.layout(@type)
      @body = {}
      return @fields = { rest: Codec.hex(Codec.octets(h[:rest])) } if @truncated

      @fields = lay.to_h { |name, _, kind| [name, h.fetch(name) { kind == :bool ? false : (kind == :addr4 ? "0.0.0.0" : 0) }] }
      @fields[:rest] = Codec.hex(Codec.octets(h[:rest] || "00000000")) if lay.first.first == :rest
      @body = {}
      %i[data original options].each { |k| @body[k] = Codec.octets(h[k]) if h.key?(k) }
      @body[:extension] = h[:extension].is_a?(ICMPExtension) ? h[:extension] : ICMPExtension.new(h[:extension]) if h[:extension]
      @body[:extension_octets] = Codec.octets(h[:extension_octets]) if h[:extension_octets]
      (self.class::ND_FIXED.fetch(@type, []).map(&:first) + %i[originate receive transmit]).each do |k|
        @body[k] = h[k] if h.key?(k)
      end
      @body[:short] = true if h[:short]
      fill_length if h[:length].nil? && @fields.key?(:length)
    end

    # A field of the four octets, by name: id, seq, mtu, gateway, pointer,
    # length, and the like.
    def [](name) = @fields.key?(name) ? @fields[name] : @body[name]

    def method_missing(name, *args)
      return self[name] if args.empty? && (@fields.key?(name) || @body.key?(name))

      super
    end

    def respond_to_missing?(name, all = false) = @fields.key?(name) || @body.key?(name) || super

    def truncated? = @truncated

    def type_name = self.class::TYPES.fetch(@type, "type #{@type}")

    def code_name = self.class::CODES.fetch(@type, {}).fetch(@code, nil)

    def error? = self.class::ERRORS.include?(@type)

    def deprecated? = self.class::DEPRECATED.include?(@type)

    # The octets of the message with +sum+ in its checksum field.
    def octets(sum)
      head = [@type, @code, sum].pack("CCn")
      return head + Codec.octets(@fields[:rest]) if @truncated

      head + pack_rest + body_octets
    end

    def body_octets
      b = String.new(encoding: Encoding::BINARY)
      lay = self.class::ND_FIXED.fetch(@type, [])
      unless @body[:short]
        lay.each { |name, _, kind| b << (kind == :addr6 ? IPAddr.new((@body[name] || "::").to_s).hton : [@body[name].to_i].pack("N")) }
      end
      %i[originate receive transmit].each { b << [@body[_1]].pack("N") if @body.key?(_1) }
      b << @body[:original] if @body[:original]
      b << @body[:extension].encode if @body[:extension]
      b << @body[:extension_octets] if @body[:extension_octets]
      b << @body[:data] if @body[:data]
      b << @body[:options] if @body[:options]
      b
    end

    # The message's size in octets; length is RFC 4884's field.
    def size = octets(0).bytesize

    # The original datagram of an error, read within what was quoted:
    #
    #   { ip: IPv4 or IPv6 or nil, transport: {...} or nil, unavailable: "why" or nil }
    #
    # transport holds what the quote reaches of the upper layer: protocol,
    # ports, a TCP sequence number, an ICMP type, code, id and sequence.
    # What the quote does not reach is left out, never guessed.
    def quote
      o = @body[:original]
      return nil unless o

      ip = begin
        self.class::QUOTED_IP.new(o)
      rescue ParseError => e
        return { ip: nil, transport: nil, unavailable: e.message }
      end
      at, proto, why = upper_layer(ip)
      return { ip: ip, transport: nil, unavailable: why } unless at

      { ip: ip, transport: transport(proto, o.byteslice(at..) || "".b), offset: at, unavailable: nil }
    end

    def to_hash
      h = { type: @type, code: @code, checksum: @checksum || computed_checksum }
      return h.merge(rest: @fields[:rest], truncated: true) if @truncated

      h.merge!(@fields.transform_values { _1 })
      @body.each do |k, v|
        h[k] = case v
               when ICMPExtension then v.to_hash
               else OCTETS.include?(k) ? Codec.hex(v) : v
               end
      end
      h
    end

    private

    def pack_rest
      w = 0
      shift = 32
      lay = self.class.layout(@type)
      return Codec.octets(@fields[:rest]) if lay.first.first == :rest

      lay.each do |name, bits, kind|
        shift -= bits
        v = @fields[name]
        v = case kind
            when :bool then v ? 1 : 0
            when :addr4 then IPAddr.new(v.to_s).to_i
            else v.to_i
            end
        w |= (v & ((1 << bits) - 1)) << shift
      end
      [w].pack("N")
    end

    # Building fresh with an extension and no length: the datagram is
    # padded to RFC 4884 section 4's 128 octets and its unit, and the
    # length set from it.
    def fill_length
      return @fields[:length] = 0 unless @body[:extension] && @body[:original]

      unit = self.class::UNIT
      size = [[@body[:original].bytesize, 128].max, 0].max
      size = ((size + unit - 1) / unit) * unit
      @body[:original] += "\x00".b * (size - @body[:original].bytesize)
      @fields[:length] = size / unit
    end

    def transport(proto, b)
      t = { protocol: proto }
      case proto
      when 6, 17
        t[:src_port], t[:dst_port] = b.unpack("nn") if b.bytesize >= 4
        t[:seq] = b.byteslice(4, 4).unpack1("N") if proto == 6 && b.bytesize >= 8
        t[:length] = b.byteslice(4, 2).unpack1("n") if proto == 17 && b.bytesize >= 6
      when 1, 58
        t[:type], t[:code] = b.unpack("CC") if b.bytesize >= 2
        t[:id], t[:seq] = b.byteslice(4, 4).unpack("nn") if b.bytesize >= 8
      end
      t[:octets] = b.bytesize
      t
    end

    def capture_rest(offset)
      shift = 0
      self.class.layout(@type).map do |name, bits, kind|
        at = offset + 4 + (shift / 8)
        len = [((shift % 8) + bits + 7) / 8, 1].max
        shift += bits
        v = @fields[name]
        Capture.field(REST_NAMES.fetch(name, name.to_s.tr("_", " ")), at, len, kind == :bool ? (v ? 1 : 0) : v,
                      rest_words(name, v, kind))
      end
    end

    def rest_words(name, v, kind)
      case kind
      when :bool then v ? "set" : "clear"
      when :hex then v
      else
        case name
        when :id then format("0x%04x (%d)", v, v)
        when :length then v.zero? ? "0, no extension" : "#{v}, original datagram #{v * self.class::UNIT} octets"
        else v.to_s
        end
      end
    end

    def capture_body(offset)
      at = offset + HEADER
      out = []
      unless @body[:short]
        self.class::ND_FIXED.fetch(@type, []).each do |name, bits, kind|
          v = @body[name]
          out << Capture.field(name.to_s.tr("_", " "), at, bits / 8, v, kind == :addr6 ? v : v.to_s)
          at += bits / 8
        end
      end
      %i[originate receive transmit].each do |k|
        next unless @body.key?(k)

        out << Capture.field("#{k} timestamp", at, 4, @body[k], "#{@body[k]} ms since midnight UT")
        at += 4
      end
      if (o = @body[:original])
        out << original_field(o, at)
        at += o.bytesize
      end
      if (e = @body[:extension])
        out << e.to_capture(at)
        at += e.encode.bytesize
      end
      { extension_octets: "extension (too short)", data: "data", options: "options" }.each do |k, name|
        next unless (v = @body[k]) && !v.empty?

        out << Capture.field(name, at, v.bytesize, Codec.hex(v))
        at += v.bytesize
      end
      out
    end

    def original_field(o, at)
      q = quote
      kids = []
      if q[:ip]
        kids << q[:ip].to_capture(at)
        if (t = q[:transport])
          kids << transport_field(t, at + q[:offset], o.byteslice(q[:offset]..) || "".b)
        elsif q[:unavailable]
          kids << Capture.field("upper layer", at + q[:ip].header_length, [o.bytesize - q[:ip].header_length, 0].max,
                                nil, "unavailable: #{q[:unavailable]}")
        end
      end
      Capture.field("original datagram", at, o.bytesize, Codec.hex(o), quote_words(q), children: kids)
    end

    # The quoted upper layer's header, as far as the quote holds it; what
    # its named fields leave, a checksum or data, is "data", so every octet
    # has a field.
    def transport_field(t, at, b)
      name = { 6 => "TCP", 17 => "UDP", 1 => "ICMP", 58 => "ICMPv6" }.fetch(t[:protocol], "protocol #{t[:protocol]}")
      kids = []
      kids << Capture.field("source port", at, 2, t[:src_port], t[:src_port].to_s) if t[:src_port]
      kids << Capture.field("destination port", at + 2, 2, t[:dst_port], t[:dst_port].to_s) if t[:dst_port]
      kids << Capture.field("length", at + 4, 2, t[:length], t[:length].to_s) if t[:protocol] == 17 && t[:length]
      kids << Capture.field("sequence number", at + 4, 4, t[:seq], t[:seq].to_s) if t[:protocol] == 6 && t[:seq]
      kids << Capture.field("type", at, 1, t[:type], t[:type].to_s) if t[:type]
      kids << Capture.field("code", at + 1, 1, t[:code], t[:code].to_s) if t[:code]
      kids << Capture.field("identifier", at + 4, 2, t[:id], format("0x%04x (%d)", t[:id], t[:id])) if t[:id]
      kids << Capture.field("sequence number", at + 6, 2, t[:seq], t[:seq].to_s) if [1, 58].include?(t[:protocol]) && t[:seq]
      Capture.field(name, at, b.bytesize, nil, transport_words(t), children: fill(kids.sort_by { _1[:offset] }, at, b))
    end

    # +kids+ with a "data" field in each gap they leave in +b+, at +at+.
    def fill(kids, at, b)
      out = []
      pos = at
      kids.each do |k|
        out << Capture.field("data", pos, k[:offset] - pos, Codec.hex(b.byteslice(pos - at, k[:offset] - pos))) if k[:offset] > pos
        out << k
        pos = k[:offset] + k[:length]
      end
      out << Capture.field("data", pos, at + b.bytesize - pos, Codec.hex(b.byteslice(pos - at..))) if pos < at + b.bytesize
      out
    end

    def transport_words(t)
      if t[:src_port] then "#{t[:src_port]} > #{t[:dst_port]}#{", seq #{t[:seq]}" if t[:protocol] == 6 && t[:seq]}"
      elsif t[:type] then "type #{t[:type]}, code #{t[:code]}#{", id #{t[:id]}, seq #{t[:seq]}" if t[:id]}"
      else "#{t[:octets]} octets"
      end
    end

    def quote_words(q)
      return "unreadable: #{q[:unavailable]}" unless q[:ip]

      t = q[:transport]
      ports = t && t[:src_port] ? " #{IPv4::PROTOCOLS.fetch(t[:protocol], t[:protocol]).downcase} #{t[:src_port]} > #{t[:dst_port]}" : ""
      "#{q[:ip].src} > #{q[:ip].dst}#{ports}"
    end

    # A first fragment's checksum covers octets in the later fragments:
    # not checked, as tshark leaves it unverified (to_capture's fragment:).
    def checksum_words
      sum = to_hash[:checksum]
      return format("0x%04x (not checked: the message goes on in later fragments)", sum) if @context&.dig(:fragment)

      case checksum_ok?
      when nil then format("0x%04x (not checked: the IPv6 source and destination are needed)", sum)
      when true then format("0x%04x (correct)", sum)
      else format("0x%04x (wrong, should be 0x%04x)", sum, computed_checksum)
      end
    end

    public

    # The message's fields at +offset+ in what was captured.
    def to_capture(offset = 0, **context)
      @context = context
      kids = [Capture.field("type", offset, 1, @type, "#{@type} #{type_name}#{' (deprecated, RFC 6918)' if deprecated?}"),
              Capture.field("code", offset + 1, 1, @code, code_name ? "#{@code} #{code_name}" : @code.to_s),
              Capture.field("checksum", offset + 2, 2, to_hash[:checksum], checksum_words)]
      if @truncated
        kids << Capture.field("truncated", offset + 4, Codec.octets(@fields[:rest]).bytesize, @fields[:rest]) unless @fields[:rest].empty?
      else
        kids.concat(capture_rest(offset))
        kids.concat(capture_body(offset))
      end
      Capture.field(self.class::NAME, offset, octets(0).bytesize, nil, to_s, children: kids)
    ensure
      @context = nil
    end
  end
end
