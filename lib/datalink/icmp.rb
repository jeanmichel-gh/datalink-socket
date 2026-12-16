# frozen_string_literal: true

require "datalink/icmp/message"

module Datalink
  # An ICMPv4 message (RFC 792), with RFC 1812's unreachable codes, RFC
  # 1191's next-hop MTU, RFC 4884's length and extension structure, and
  # RFC 8335's Extended Echo (routescope docs/design/icmp.md).
  #
  #   ICMP.new(type: ICMP::ECHO_REQUEST, id: 7, seq: 1, data: "abcd")
  #   ICMP.new(octets)                # as captured, a wrong checksum kept
  #   msg.encode                      # the octets back
  #
  # The checksum is kept as read and written back; a message built with
  # none gets RFC 792's. Validation, apart, says what is wrong.
  class ICMP < ICMPMessage
    NAME = "ICMP"
    QUOTED_IP = IPv4

    ECHO_REPLY = 0
    DESTINATION_UNREACHABLE = 3
    SOURCE_QUENCH = 4
    REDIRECT = 5
    ECHO_REQUEST = 8
    TIME_EXCEEDED = 11
    PARAMETER_PROBLEM = 12
    TIMESTAMP = 13
    TIMESTAMP_REPLY = 14
    EXTENDED_ECHO_REQUEST = 42
    EXTENDED_ECHO_REPLY = 43

    # RFC 792's "Summary of Message Types", RFC 6918 section 2's
    # deprecated ones, and RFC 8335's Extended Echo.
    TYPES = {
      0 => "echo reply", 3 => "destination unreachable", 4 => "source quench", 5 => "redirect",
      6 => "alternate host address", 8 => "echo request", 11 => "time exceeded", 12 => "parameter problem",
      13 => "timestamp", 14 => "timestamp reply", 15 => "information request", 16 => "information reply",
      17 => "address mask request", 18 => "address mask reply", 30 => "traceroute",
      31 => "datagram conversion error", 32 => "mobile host redirect", 33 => "IPv6 where-are-you",
      34 => "IPv6 I-am-here", 35 => "mobile registration request", 36 => "mobile registration reply",
      37 => "domain name request", 38 => "domain name reply", 39 => "SKIP",
      42 => "extended echo request", 43 => "extended echo reply"
    }.freeze
    DEPRECATED = [6, 15, 16, 17, 18, *30..39].freeze

    # RFC 1812 section 4.3.3.1, with RFC 1122 section 3.2.2.1's 8 to 10;
    # RFC 792's redirect, time exceeded and parameter problem codes; RFC
    # 8335 section 3's reply codes.
    CODES = {
      3 => { 0 => "net unreachable", 1 => "host unreachable", 2 => "protocol unreachable",
             3 => "port unreachable", 4 => "fragmentation needed and DF set", 5 => "source route failed",
             6 => "destination network unknown", 7 => "destination host unknown",
             8 => "source host isolated", 9 => "network administratively prohibited",
             10 => "host administratively prohibited", 11 => "network unreachable for type of service",
             12 => "host unreachable for type of service", 13 => "communication administratively prohibited",
             14 => "host precedence violation", 15 => "precedence cutoff in effect" },
      5 => { 0 => "for the network", 1 => "for the host", 2 => "for the type of service and network",
             3 => "for the type of service and host" },
      11 => { 0 => "time to live exceeded in transit", 1 => "fragment reassembly time exceeded" },
      12 => { 0 => "pointer indicates the error" },
      43 => { 0 => "no error", 1 => "malformed query", 2 => "no such interface", 3 => "no such table entry",
              4 => "multiple interfaces satisfy query" }
    }.freeze

    ERRORS = [3, 4, 5, 11, 12].freeze
    # RFC 4884 sections 4.1 to 4.3 and 4.6: the length counts 32-bit words.
    EXTENDABLE = [3, 11, 12].freeze
    UNIT = 4

    REST = {
      0 => [[:id, 16], [:seq, 16]],
      8 => [[:id, 16], [:seq, 16]],
      3 => [[:unused, 8], [:length, 8], [:mtu, 16]],
      4 => [[:unused, 32]],
      5 => [[:gateway, 32, :addr4]],
      11 => [[:unused, 8], [:length, 8], [:unused2, 16]],
      12 => [[:pointer, 8], [:length, 8], [:unused, 16]],
      13 => [[:id, 16], [:seq, 16]],
      14 => [[:id, 16], [:seq, 16]],
      42 => [[:id, 16], [:seq, 8], [:reserved, 7], [:local, 1, :bool]],
      43 => [[:id, 16], [:seq, 8], [:state, 3], [:reserved, 2], [:active, 1, :bool], [:ipv4, 1, :bool],
             [:ipv6, 1, :bool]]
    }.freeze
    BODY = { 3 => :error, 4 => :error, 5 => :error, 11 => :error, 12 => :error, 13 => :timestamps,
             14 => :timestamps, 42 => :extension }.freeze
    ND_FIXED = {}.freeze

    def encode = octets(@checksum || computed_checksum)

    def computed_checksum = Codec.checksum(octets(0))

    # Whether the checksum field holds RFC 792's checksum.
    def checksum_ok?(**) = Codec.checksum(octets(@checksum || computed_checksum)).zero?

    # tcpdump 4.99's words for the message (its print-icmp.c), measured on
    # the fixtures and on messages built here: "echo request, id 7, seq 1,
    # length 64".
    # A message cut inside its 8-octet header is tcpdump's "[|icmp]", the
    # whole of its line after the addresses.
    def to_s
      return "[|icmp]" if truncated?

      words = case @type
              when ECHO_REQUEST, ECHO_REPLY then "#{type_name}, id #{self[:id]}, seq #{self[:seq]}"
              when DESTINATION_UNREACHABLE then unreachable_words
              when REDIRECT
                to = %w[net host tos-net tos-host][@code] || @code.to_s
                "redirect #{quoted_dst} to #{to} #{self[:gateway]}"
              when TIME_EXCEEDED then @code == 1 ? "ip reassembly time exceeded" : "time exceeded in-transit"
              when PARAMETER_PROBLEM then @code.zero? ? "parameter problem - octet #{self[:pointer]}" : "parameter problem - code #{@code}"
              when TIMESTAMP, TIMESTAMP_REPLY
                "time stamp #{@type == TIMESTAMP ? 'query' : 'reply'} id #{self[:id]} seq #{self[:seq]}"
              when SOURCE_QUENCH then "source quench"
              when EXTENDED_ECHO_REQUEST then "extended echo request, id #{self[:id]}, seq #{self[:seq]}"
              when EXTENDED_ECHO_REPLY then "extended echo reply, id #{self[:id]}, seq #{self[:seq]}, #{code_name || "code #{@code}"}"
              else type_name
              end
      "#{words}, length #{size}"
    end

    private

    def quoted_dst = quote&.dig(:ip)&.dst || "?"

    # Where the quoted datagram's upper layer starts: past the header's
    # IHL, options stepped over; none in a fragment other than the first.
    def upper_layer(ip)
      return [nil, nil, "a fragment other than the first: no upper-layer header"] unless ip.first_fragment?

      at = ip.header_length
      return [nil, nil, "the quote ends inside the IPv4 header"] if at > @body[:original].bytesize

      [at, ip.protocol, nil]
    end

    def unreachable_words
      dst = quoted_dst
      t = quote&.dig(:transport)
      case @code
      when 0 then "net #{dst} unreachable"
      when 1 then "host #{dst} unreachable"
      when 2 then "#{dst} protocol #{t ? t[:protocol] : '?'} unreachable"
      when 3
        if t && t[:dst_port]
          "#{dst} #{IPv4::PROTOCOLS.fetch(t[:protocol], t[:protocol].to_s).downcase} port #{t[:dst_port]} unreachable"
        else "#{dst} port unreachable"
        end
      when 4 then self[:mtu].zero? ? "#{dst} unreachable - need to frag" : "#{dst} unreachable - need to frag (mtu #{self[:mtu]})"
      when 5 then "#{dst} unreachable - source route failed"
      when 6 then "net #{dst} unreachable - unknown"
      when 7 then "host #{dst} unreachable - unknown"
      when 8 then "#{dst} unreachable - source host isolated"
      when 9 then "net #{dst} unreachable - admin prohibited"
      when 10 then "host #{dst} unreachable - admin prohibited"
      when 11 then "net #{dst} unreachable - tos prohibited"
      when 12 then "host #{dst} unreachable - tos prohibited"
      when 13 then "#{dst} unreachable - admin prohibited filter"
      when 14 then "#{dst} unreachable - host precedence violation"
      when 15 then "#{dst} unreachable - precedence cutoff"
      else "#{dst} unreachable - #{@code}"
      end
    end
  end
end
