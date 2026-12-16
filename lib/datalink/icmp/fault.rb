# frozen_string_literal: true

module Datalink
  class ICMP < ICMPMessage
    # The catalog of crafted ICMP and ICMPv6 messages, as bfd4r's BFD::Fault
    # and bgp4r's BGP::Fault (routescope docs/design/icmp.md,
    # "Datalink::ICMP::Fault and Behaviour"). Each entry is an IP packet
    # with one thing wrong, so Validation finds exactly one finding in it,
    # the entry's. The fault matrix (docs/fault-matrix.md) runs each one's
    # octets through the decoder and Validation; the kernel's reaction to
    # each, sent by the live injector, is a later design.
    module Fault
      H1 = "10.0.0.10"      # the host the messages are sent to
      R1 = "10.0.0.1"       # its first-hop router
      R3 = "10.0.0.3"       # a router on the same link
      FAR = "10.0.2.1"      # a destination behind R1
      SUBNET = "10.0.0.0/24"
      H1_6 = "fd00::10"
      R1_6 = "fe80::1"      # the first hop, by its link-local address
      R3_6 = "fe80::3"
      FAR_6 = "fd00:50::1"

      # A UDP datagram from H1 to FAR, as an error quotes it.
      def self.udp(dst: FAR, **ip)
        IPv4.new(src: H1, dst: dst, protocol: 17, ttl: 1, **ip, payload: "82860026000f0000" + ("00" * 7))
      end

      def self.udp6(dst: FAR_6, next_header: 17, payload: "82860026000f0000" + ("00" * 7))
        IPv6.new(src: H1_6, dst: dst, next_header: next_header, hop_limit: 1, payload: payload)
      end

      # The IPv4 packet carrying +message+ from +src+ to H1.
      def self.v4(message, src: R1, ttl: 64)
        IPv4.new(src: src, dst: H1, protocol: 1, ttl: ttl, payload: message.is_a?(String) ? message : message.encode)
      end

      # The IPv6 packet carrying +message+ from +src+ to H1_6, its checksum
      # over that pseudo-header.
      def self.v6(message, src: R1_6, hop_limit: 255)
        payload = message.is_a?(String) ? message : message.encode(src: src, dst: H1_6)
        IPv6.new(src: src, dst: H1_6, next_header: ICMP6::NEXT_HEADER, hop_limit: hop_limit, payload: payload)
      end

      # An ICMPv6 message from raw octets, its checksum set right.
      def self.raw6(octets, src: R1_6)
        b = Codec.octets(octets).dup
        b[2, 2] = "\x00\x00".b
        sum = Codec.checksum(IPv6.pseudo_header(src, H1_6, b.bytesize, ICMP6::NEXT_HEADER) + b)
        b[2, 2] = [sum].pack("n")
        b
      end

      def self.interface = ICMPExtensionObject.interface_information(role: 0, ifindex: 2, address: R1, name: "e0", mtu: 1400)

      def self.extended(**ext)
        ICMP.new(type: TIME_EXCEEDED, original: udp, extension: ICMPExtension.new(objects: [interface], **ext))
      end

      def self.echo = ICMP.new(type: ECHO_REQUEST, id: 1, seq: 1, data: "6162636465666768")

      def self.redirect6(**fields)
        ICMP6.new({ type: ICMP6::REDIRECT, target: R3_6, destination: FAR_6, options: "" }.merge(fields))
      end

      # Each entry: [name, the Validation finding it makes, what it is, a
      # block that builds the IP packet], then the context Validation is
      # given beyond the packet (first_hop:, subnet:). The RFC's
      # expectation is the finding's rule (Validation::RULES).
      CATALOG = [
        [:truncated, :truncated, "an echo request cut to 6 octets",
         -> { v4(echo.encode.byteslice(0, 6)) }],
        [:bad_checksum, :checksum, "an echo request with a checksum one off",
         -> { v4(ICMP.new(echo.to_hash.merge(checksum: echo.computed_checksum ^ 1))) }],
        [:unknown_type, :unknown_type, "type 99, which no RFC defines",
         -> { v4(ICMP.new(type: 99, rest: "00000000", data: "")) }],
        [:deprecated_mask, :deprecated, "an address mask request, type 17",
         -> { v4(ICMP.new(type: 17, rest: "00010001", data: "00000000")) }],
        [:short_quote, :short_quote, "a port unreachable quoting the header and 4 octets",
         -> { v4(ICMP.new(type: DESTINATION_UNREACHABLE, code: 3, original: udp.encode.byteslice(0, 24))) }],
        [:error_for_error, :error_for_error, "a time exceeded quoting a port unreachable",
         lambda {
           inner = ICMP.new(type: DESTINATION_UNREACHABLE, code: 3, original: udp.encode.byteslice(0, 28))
           v4(ICMP.new(type: TIME_EXCEEDED, original: IPv4.new(src: FAR, dst: H1, protocol: 1, ttl: 1,
                                                               payload: inner.encode).encode.byteslice(0, 28)))
         }],
        [:error_for_fragment, :error_for_fragment, "a time exceeded quoting a fragment at offset 1480",
         -> { v4(ICMP.new(type: TIME_EXCEEDED, original: udp(fragment_offset: 185).encode)) }],
        [:error_for_broadcast, :error_for_multicast, "a port unreachable quoting a datagram to 255.255.255.255",
         -> { v4(ICMP.new(type: DESTINATION_UNREACHABLE, code: 3, original: udp(dst: "255.255.255.255").encode)) }],
        [:redirect_network, :redirect_network, "a redirect for the network, code 0",
         -> { v4(ICMP.new(type: REDIRECT, code: 0, gateway: R3, original: udp.encode.byteslice(0, 28))) },
         { first_hop: R1, subnet: SUBNET }],
        [:redirect_off_link, :redirect_off_link, "a redirect to a gateway on another subnet",
         -> { v4(ICMP.new(type: REDIRECT, code: 1, gateway: "192.0.2.3", original: udp.encode.byteslice(0, 28))) },
         { first_hop: R1, subnet: SUBNET }],
        [:redirect_not_first_hop, :redirect_not_first_hop, "a redirect from a router not the first hop",
         -> { v4(ICMP.new(type: REDIRECT, code: 1, gateway: R3, original: udp.encode.byteslice(0, 28)), src: "10.0.0.9") },
         { first_hop: R1, subnet: SUBNET }],
        [:extension_past_message, :extension_past_message, "a time exceeded whose length, 64 words, runs past it",
         -> { v4(ICMP.new(type: TIME_EXCEEDED, length: 64, original: udp.encode + ("\x00".b * 80))) }],
        [:extension_quote_short, :extension_quote_short, "an extension after a 32-octet original datagram",
         -> { v4(ICMP.new(type: TIME_EXCEEDED, length: 8, original: udp.encode.byteslice(0, 32), extension: ICMPExtension.new(objects: [interface]))) }],
        [:extension_short, :extension_short, "a length of 32 words followed by 2 octets",
         -> { v4(ICMP.new(type: TIME_EXCEEDED, length: 32, original: udp.encode + ("\x00".b * 93) + "\x20\x00".b)) }],
        [:extension_version, :extension_version, "extension version 1",
         -> { v4(extended(version: 1)) }],
        [:extension_checksum, :extension_checksum, "an extension checksum one off",
         lambda {
           e = ICMPExtension.new(objects: [interface])
           v4(ICMP.new(type: TIME_EXCEEDED, original: udp, extension: ICMPExtension.new(objects: [interface], checksum: e.computed_checksum ^ 1)))
         }],
        [:extension_object_length, :extension_object_length, "an object of length 2, under its header",
         -> { v4(extended(trailing: "00020200")) }],
        [:v6_bad_checksum, :checksum, "an ICMPv6 echo request with a checksum one off",
         lambda {
           m = ICMP6.new(type: ICMP6::ECHO_REQUEST, id: 1, seq: 1)
           v6(ICMP6.new(m.to_hash.merge(checksum: m.computed_checksum(src: R1_6, dst: H1_6) ^ 1)))
         }],
        [:v6_unknown_informational, :unknown_type, "ICMPv6 type 200, informational and undefined",
         -> { v6(ICMP6.new(type: 200, rest: "00000000", data: "")) }],
        [:v6_unknown_error, :unknown_error, "ICMPv6 type 5, an undefined error",
         -> { v6(ICMP6.new(type: 5, rest: "00000000", data: udp6.encode)) }],
        [:v6_no_upper_layer, :no_upper_layer, "a port unreachable quoting a Hop-by-Hop header cut short",
         -> { v6(ICMP6.new(type: ICMP6::DESTINATION_UNREACHABLE, code: 4, original: udp6(next_header: 0, payload: "1100").encode)) }],
        [:v6_error_for_multicast, :error_for_multicast, "a port unreachable quoting a datagram to ff02::1",
         -> { v6(ICMP6.new(type: ICMP6::DESTINATION_UNREACHABLE, code: 4, original: udp6(dst: "ff02::1").encode)) }],
        [:v6_error_for_redirect, :error_for_error, "a time exceeded quoting a redirect",
         lambda {
           r = redirect6.encode(src: R1_6, dst: H1_6)
           v6(ICMP6.new(type: ICMP6::TIME_EXCEEDED, original: udp6(next_header: 58, payload: Codec.hex(r)).encode))
         }],
        [:nd_bad_checksum, :nd_checksum, "a neighbor advertisement with a checksum one off",
         lambda {
           m = ICMP6.new(type: ICMP6::NEIGHBOR_ADVERTISEMENT, solicited: true, target: R1_6)
           v6(ICMP6.new(m.to_hash.merge(checksum: m.computed_checksum(src: R1_6, dst: H1_6) ^ 1)))
         }],
        [:nd_hop_limit, :nd_hop_limit, "a neighbor advertisement with hop limit 64",
         -> { v6(ICMP6.new(type: ICMP6::NEIGHBOR_ADVERTISEMENT, solicited: true, target: R1_6), hop_limit: 64) }],
        [:nd_code, :nd_code, "a neighbor solicitation with code 1",
         -> { v6(ICMP6.new(type: ICMP6::NEIGHBOR_SOLICITATION, code: 1, target: H1_6)) }],
        [:nd_short, :nd_short, "a neighbor solicitation of 16 octets",
         -> { v6(raw6("87000000" + "00000000" + ("00" * 8))) }],
        [:nd_option_length, :nd_option_length, "a neighbor solicitation with an option of length 0",
         -> { v6(ICMP6.new(type: ICMP6::NEIGHBOR_SOLICITATION, target: H1_6, options: "0100000000000000")) }],
        [:nd_target_multicast, :nd_target_multicast, "a neighbor solicitation for ff02::1",
         -> { v6(ICMP6.new(type: ICMP6::NEIGHBOR_SOLICITATION, target: "ff02::1")) }],
        [:nd_source_global, :nd_source, "a redirect from a global address",
         -> { v6(redirect6, src: "fd00::1") }, { first_hop: "fd00::1" }],
        [:nd_redirect_multicast, :nd_redirect_destination, "a redirect for ff02::1",
         -> { v6(redirect6(destination: "ff02::1")) }, { first_hop: R1_6 }],
        [:nd_redirect_target, :nd_redirect_target, "a redirect to a global target, not the destination",
         -> { v6(redirect6(target: "fd00::3")) }, { first_hop: R1_6 }],
        [:nd_redirect_not_first_hop, :nd_redirect_not_first_hop, "a redirect from a router not the first hop",
         -> { v6(redirect6, src: "fe80::9") }, { first_hop: R1_6 }]
      ].freeze

      # The controls: valid messages, with no finding.
      CONTROLS = [
        [:valid, nil, "an echo request", -> { v4(echo) }],
        [:valid_redirect, nil, "a host redirect from the first hop to a router on the link",
         -> { v4(ICMP.new(type: REDIRECT, code: 1, gateway: R3, original: udp.encode.byteslice(0, 28))) },
         { first_hop: R1, subnet: SUBNET }],
        [:valid_extension, nil, "a time exceeded with RFC 5837's interface object", -> { v4(extended) }],
        [:valid_redirect6, nil, "an ND redirect from the first hop", -> { v6(redirect6) }, { first_hop: R1_6 }]
      ].freeze

      Entry = Struct.new(:name, :finding, :what, :build, :context) do
        def rule = finding && Validation::RULES.fetch(finding)
        def wire = build.call.encode
      end

      module_function

      def entries = (CONTROLS + CATALOG).map { |n, f, w, b, c| Entry.new(n, f, w, b, c || {}) }

      def names = CATALOG.map(&:first)

      def entry(name) = entries.find { _1.name == name.to_sym } || raise(ArgumentError, "no fault #{name}")

      # The octets of an IP packet read back: its header and its message.
      def decode(octets)
        b = Codec.octets(octets)
        if (b.getbyte(0) >> 4) == 6
          ip = IPv6.new(b)
          c = ip.chain
          [ip, ICMP6.new(Codec.octets(ip.payload).byteslice(c[:offset]..))]
        else
          ip = IPv4.new(b)
          [ip, ICMP.new(Codec.octets(ip.payload))]
        end
      end

      # +name+'s octets through the decoder and Validation under +policy+.
      def check(name, policy: :rfc)
        e = entry(name)
        ip, message = decode(e.wire)
        Validation.check(message, policy: policy, ip: ip, **e.context)
      end

      # The fault matrix: each entry, what its RFC asks of a receiver, and
      # what the decoder and Validation make of it. docs/fault-matrix.md is
      # this, written by rake fault_matrix and held by a test.
      def matrix
        rows = entries.map do |e|
          rfc = check(e.name)
          strict = check(e.name, policy: :strict)
          ip, message = decode(e.wire)
          expect = e.rule ? "#{e.rule.action} (#{e.rule.section})" : "accept"
          found = rfc.names.empty? ? "none" : rfc.names.map { "`#{_1}`" }.join(", ")
          raised = strict.findings.any? { _1.verdict == :violation } ? "violation" : "finding"
          raised = "—" if rfc.names.empty?
          "| `#{e.name}` | #{e.what} | #{expect} | #{found} | #{raised} | #{ip.to_s.sub(/\AIP6? /, '')}: #{message} |"
        end
        <<~MD
          # The fault matrix

          What the decoder and `Datalink::ICMP::Validation` make of each crafted
          message of `Datalink::ICMP::Fault`, against what its RFC asks of a
          receiver (routescope `docs/design/icmp.md`, step 3).

          **Generated** by `rake fault_matrix` from `lib/datalink/icmp/fault.rb`.
          Do not edit it by hand; `test/unit/test_icmp_fault.rb` fails when it
          differs from the catalog.

          Each entry is an IP packet with one thing wrong, so Validation finds
          one finding, the entry's own; the four controls are valid and find
          none. **RFC expects** is the receiver action the finding's section
          asks: `discard`, `accept`, or `record` where the RFC asks nothing of
          a receiver. **:strict** is what the strict policy makes of it: a
          violation where the RFC leaves the receiver a choice (a SHOULD, or
          nothing said), a finding where it does not. The context checks are
          given their context: the receiver's first hop and the subnet the
          message arrived on.

          The kernel's reaction to each, sent by the live injector to a Linux
          node, an FRR router and one of our routers, is a later design
          (the owner's answer 4); its columns join this table then.

          | Case | What | RFC expects | Validation (`:rfc`) | `:strict` | Decoded |
          | --- | --- | --- | --- | --- | --- |
          #{rows.join("\n")}
        MD
      end
    end
  end
end
