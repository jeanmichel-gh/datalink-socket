# frozen_string_literal: true

require "datalink/icmp/message"

module Datalink
  # An ICMPv6 message (RFC 4443), with RFC 4861's five Neighbor Discovery
  # messages (fixed fields read, options kept as octets), RFC 4884's
  # length and extension structure, and RFC 8335's Extended Echo
  # (routescope docs/design/icmp.md).
  #
  #   ICMP6.new(type: ICMP6::ECHO_REQUEST, id: 7, seq: 1).encode(src: "fd00::1", dst: "fd00::2")
  #
  # The checksum covers an IPv6 pseudo-header (RFC 4443 section 2.3), so
  # computing or checking it needs the outer source and destination. A
  # message parsed from its octets alone keeps its checksum and
  # round-trips; checksum_ok? answers nil, unavailable, without them.
  class ICMP6 < ICMPMessage
    NAME = "ICMPv6"
    QUOTED_IP = IPv6
    NEXT_HEADER = 58

    DESTINATION_UNREACHABLE = 1
    PACKET_TOO_BIG = 2
    TIME_EXCEEDED = 3
    PARAMETER_PROBLEM = 4
    ECHO_REQUEST = 128
    ECHO_REPLY = 129
    ROUTER_SOLICITATION = 133
    ROUTER_ADVERTISEMENT = 134
    NEIGHBOR_SOLICITATION = 135
    NEIGHBOR_ADVERTISEMENT = 136
    REDIRECT = 137
    EXTENDED_ECHO_REQUEST = 160
    EXTENDED_ECHO_REPLY = 161

    # RFC 4443 sections 3 and 4, RFC 4861 section 4, RFC 8335.
    TYPES = {
      1 => "destination unreachable", 2 => "packet too big", 3 => "time exceeded", 4 => "parameter problem",
      128 => "echo request", 129 => "echo reply", 133 => "router solicitation", 134 => "router advertisement",
      135 => "neighbor solicitation", 136 => "neighbor advertisement", 137 => "redirect",
      160 => "extended echo request", 161 => "extended echo reply"
    }.freeze
    DEPRECATED = [].freeze

    CODES = {
      1 => { 0 => "no route to destination", 1 => "communication with destination administratively prohibited",
             2 => "beyond scope of source address", 3 => "address unreachable", 4 => "port unreachable",
             5 => "source address failed ingress/egress policy", 6 => "reject route to destination" },
      3 => { 0 => "hop limit exceeded in transit", 1 => "fragment reassembly time exceeded" },
      4 => { 0 => "erroneous header field encountered", 1 => "unrecognized Next Header type encountered",
             2 => "unrecognized IPv6 option encountered" },
      161 => ICMP::CODES[43]
    }.freeze

    ERRORS = [1, 2, 3, 4].freeze
    # RFC 4884 sections 4.4 to 4.6: the length counts 64-bit words, and only
    # Destination Unreachable and Time Exceeded carry it.
    EXTENDABLE = [1, 3].freeze
    UNIT = 8

    REST = {
      1 => [[:length, 8], [:unused, 24]],
      2 => [[:mtu, 32]],
      3 => [[:length, 8], [:unused, 24]],
      4 => [[:pointer, 32]],
      128 => [[:id, 16], [:seq, 16]],
      129 => [[:id, 16], [:seq, 16]],
      133 => [[:reserved, 32]],
      134 => [[:hop_limit, 8], [:managed, 1, :bool], [:other, 1, :bool], [:flags, 6], [:lifetime, 16]],
      135 => [[:reserved, 32]],
      136 => [[:router, 1, :bool], [:solicited, 1, :bool], [:override, 1, :bool], [:reserved, 29]],
      137 => [[:reserved, 32]],
      160 => ICMP::REST[42],
      161 => ICMP::REST[43]
    }.freeze
    BODY = { 1 => :error, 2 => :error, 3 => :error, 4 => :error, 133 => :nd, 134 => :nd, 135 => :nd,
             136 => :nd, 137 => :nd, 160 => :extension }.freeze
    # RFC 4861 sections 4.1 to 4.5: what comes before the options.
    ND_FIXED = {
      133 => [],
      134 => [[:reachable_time, 32], [:retrans_timer, 32]],
      135 => [[:target, 128, :addr6]],
      136 => [[:target, 128, :addr6]],
      137 => [[:target, 128, :addr6], [:destination, 128, :addr6]]
    }.freeze

    # The octets, with the stored checksum, or one computed over the
    # pseudo-header of +src+ and +dst+.
    def encode(src: nil, dst: nil)
      return octets(@checksum) if @checksum

      sum = computed_checksum(src: src, dst: dst) or
        raise ArgumentError, "an ICMPv6 checksum needs the IPv6 source and destination: encode(src:, dst:)"
      octets(sum)
    end

    def computed_checksum(src: context_src, dst: context_dst)
      return nil unless src && dst

      b = octets(0)
      Codec.checksum(IPv6.pseudo_header(src, dst, b.bytesize, NEXT_HEADER) + b)
    end

    # true or false with the outer addresses, nil (unavailable) without.
    def checksum_ok?(src: context_src, dst: context_dst)
      return nil unless src && dst

      b = octets(@checksum || computed_checksum(src: src, dst: dst))
      Codec.checksum(IPv6.pseudo_header(src, dst, b.bytesize, NEXT_HEADER) + b).zero?
    end

    # Another instance is copied through to_hash: re-parsing it through
    # encode needs the addresses its checksum is computed over.
    def copy_source = to_hash

    def to_hash
      h = super
      h[:checksum] = @checksum
      h
    end

    # tcpdump -n's words (4.99, its print-icmp6.c), measured on every
    # fixture: "echo request, id 25361, seq 1, length 64".
    # A message cut inside its header, or an ND message inside its fixed
    # part, is its type, an unreachable's code, then tcpdump's "[|icmp6]".
    def to_s
      if truncated? || self[:short]
        code = @type == DESTINATION_UNREACHABLE ? ", #{TCPDUMP_UNREACHABLE.fetch(@code, "unknown code (#{@code})")}" : ""
        return "#{type_name}#{code} [|icmp6]"
      end

      words = case @type
              when ECHO_REQUEST, ECHO_REPLY then "#{type_name}, id #{self[:id]}, seq #{self[:seq]}"
              when DESTINATION_UNREACHABLE then unreachable_words
              when PACKET_TOO_BIG then "packet too big, mtu #{self[:mtu]}"
              when TIME_EXCEEDED
                @code == 1 ? "time exceeded reassembly time exceeded" : "time exceeded in-transit for #{quote&.dig(:ip)&.dst || '?'}"
              when PARAMETER_PROBLEM then "parameter problem, #{code_name || "code #{@code}"}, pointer #{self[:pointer]}"
              when NEIGHBOR_SOLICITATION then "neighbor solicitation, who has #{self[:target]}"
              when NEIGHBOR_ADVERTISEMENT then "neighbor advertisement, tgt is #{self[:target]}"
              when REDIRECT then "redirect, #{self[:destination]} to #{self[:target]}"
              when EXTENDED_ECHO_REQUEST then "extended echo request, id #{self[:id]}, seq #{self[:seq]}"
              when EXTENDED_ECHO_REPLY then "extended echo reply, id #{self[:id]}, seq #{self[:seq]}, #{code_name || "code #{@code}"}"
              else type_name
              end
      "#{words}, length #{size}"
    end

    private

    def context_src = @context && @context[:src]
    def context_dst = @context && @context[:dst]

    # Where the quoted packet's upper layer starts: past the extension
    # headers RFC 8200 section 4 defines, as far as the quote holds them.
    def upper_layer(ip)
      c = ip.chain
      return [nil, nil, c[:unavailable]] unless c[:protocol]

      [IPv6::HEADER + c[:offset], c[:protocol], nil]
    end

    # tcpdump's word for each unreachable code, measured for 4 alone.
    TCPDUMP_UNREACHABLE = { 0 => "unreachable route", 1 => "unreachable prohibited", 2 => "beyond scope",
                            3 => "unreachable address", 4 => "unreachable port" }.freeze

    def unreachable_words
      q = quote
      dst = q&.dig(:ip)&.dst || "?"
      t = q&.dig(:transport)
      case @code
      when 0 then "destination unreachable, unreachable route #{dst}"
      when 1 then "destination unreachable, unreachable prohibited #{dst}"
      when 2 then "destination unreachable, beyond scope #{dst}"
      when 3 then "destination unreachable, unreachable address #{dst}"
      when 4
        port = t && t[:dst_port] ? " #{IPv6::PROTOCOLS.fetch(t[:protocol], t[:protocol].to_s).downcase} port #{t[:dst_port]}" : ""
        "destination unreachable, unreachable port, #{dst}#{port}"
      else "destination unreachable, unknown code (#{@code})"
      end
    end
  end
end
