# frozen_string_literal: true

require "ipaddr"

module Datalink
  class ICMP < ICMPMessage
    # What a captured or crafted ICMP or ICMPv6 message violates, so
    # routescope and a scenario can say it (routescope docs/design/icmp.md,
    # "Datalink::ICMP::Validation"). It changes nothing: the kernel decides
    # what a message does, and the codec keeps every message as it came.
    #
    # Three kinds of result are kept apart. A packet finding is decided from
    # the bytes. A context check needs what is outside the packet: the outer
    # IP header (ip:), the receiver's first-hop router for the destination
    # (first_hop:), the subnet the message arrived on (subnet:); without it
    # the check answers :unavailable, never pass or fail. The kernel's
    # reaction is read from the kernel by routescope, never here.
    #
    # The receive policies (protocol-conventions, amendment 2) change only
    # what is reported. :rfc reports each finding with what its RFC asks of
    # a receiver. :lenient reaches the same verdicts and also lists every
    # check that passed. :strict raises a finding to a violation where its
    # RFC leaves the receiver a choice (a SHOULD, or nothing said), and only
    # there: RULES' strict column.
    module Validation
      # Each rule: the RFC sections read for it, what they ask of a receiver
      # (:discard, :accept, or :record where they ask nothing of it), whether
      # :strict may raise it, and what it is. Each row was read against its
      # RFC in specs/ on 2026-12-16.
      Rule = Struct.new(:section, :action, :strict, :what)
      RULES = {
        truncated: Rule.new("792", :record, true, "fewer than the 8 octets of the header"),
        checksum: Rule.new("792; 4443 2.3", :record, true, "the checksum is wrong"),
        unknown_type: Rule.new("1122 3.2.2; 4443 2.4 (b)", :discard, false,
                               "a type no RFC defines (ICMPv6: an informational one)"),
        unknown_error: Rule.new("4443 2.4 (a)", :accept, false,
                                "an ICMPv6 error of a type no RFC defines, passed to the upper layer"),
        deprecated: Rule.new("6918 2", :record, true, "a type RFC 6918 deprecates"),
        short_quote: Rule.new("792; 1122 3.2.2", :record, true,
                              "an error quoting less than the IP header and 8 octets of its datagram"),
        no_upper_layer: Rule.new("4443 2.4 (d)", :discard, false,
                                 "an ICMPv6 error whose quoted packet does not reach its upper-layer protocol"),
        error_for_error: Rule.new("1812 4.3.2.7; 1122 3.2.2; 4443 2.4 (e.1), (e.2)", :record, true,
                                  "an error sent for an ICMP error or an ICMPv6 redirect"),
        error_for_fragment: Rule.new("1812 4.3.2.7", :record, true,
                                     "an error sent for a fragment other than the first"),
        error_for_multicast: Rule.new("1812 4.3.2.7; 4443 2.4 (e.3)", :record, true,
                                      "an error sent for a packet to a multicast or the limited broadcast address"),
        redirect_network: Rule.new("1812 5.2.7.2; 1122 3.2.2.2", :accept, false,
                                   "a network redirect (code 0 or 2), which routers must not send and hosts must accept"),
        redirect_off_link: Rule.new("1122 3.2.2.2", :discard, true,
                                    "a redirect to a gateway not on the subnet it arrived on"),
        redirect_not_first_hop: Rule.new("1122 3.2.2.2", :discard, true,
                                         "a redirect from a router that is not the first hop for its destination"),
        extension_past_message: Rule.new("4884 4, 9", :record, true,
                                         "a length that runs past the message"),
        extension_quote_short: Rule.new("4884 4", :record, true,
                                        "an extension after an original datagram of fewer than 128 octets"),
        extension_short: Rule.new("4884 7", :record, true,
                                  "fewer than the 4 octets of an extension header after the datagram"),
        extension_version: Rule.new("4884 7", :record, true, "an extension version other than 2"),
        extension_checksum: Rule.new("4884 7, 9", :record, true, "the extension's checksum is wrong"),
        extension_object_length: Rule.new("4884 8, 9", :record, true,
                                          "an object shorter than its header or running past the structure"),
        nd_checksum: Rule.new("4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1", :discard, false,
                              "a Neighbor Discovery message with a wrong checksum"),
        nd_hop_limit: Rule.new("4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1", :discard, false,
                               "a Neighbor Discovery message with a hop limit other than 255"),
        nd_code: Rule.new("4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1", :discard, false,
                          "a Neighbor Discovery message with a code other than 0"),
        nd_short: Rule.new("4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1", :discard, false,
                           "a Neighbor Discovery message shorter than its type's fixed part"),
        nd_option_length: Rule.new("4861 4.6, 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1", :discard, false,
                                   "an option of length 0, or one running past the message"),
        nd_target_multicast: Rule.new("4861 7.1.1, 7.1.2", :discard, false,
                                      "a neighbor solicitation or advertisement for a multicast target"),
        nd_source: Rule.new("4861 6.1.2, 8.1", :discard, false,
                            "a router advertisement or redirect from an address that is not link-local"),
        nd_redirect_destination: Rule.new("4861 8.1", :discard, false,
                                          "a redirect for a multicast destination"),
        nd_redirect_target: Rule.new("4861 8.1", :discard, false,
                                     "a redirect target neither link-local nor the destination"),
        nd_redirect_not_first_hop: Rule.new("4861 8.1", :discard, false,
                                            "a redirect from a router that is not the first hop for its destination")
      }.freeze

      POLICIES = %i[rfc lenient strict].freeze

      # One finding: its rule's name, :finding, :violation (raised by
      # :strict) or :unavailable (a context check without its context),
      # and what was seen.
      Finding = Struct.new(:name, :verdict, :detail) do
        def rule = RULES.fetch(name)
        def section = rule.section
        def action = rule.action
        def to_h = { name: name, verdict: verdict, section: section, action: action, detail: detail }
      end

      # What a check found: its findings, and under :lenient every check
      # that passed. ok? when nothing was found, unavailable checks aside.
      Report = Struct.new(:policy, :findings, :passed) do
        def ok? = findings.none? { _1.verdict != :unavailable }
        def names = findings.reject { _1.verdict == :unavailable }.map(&:name)
        def unavailable = findings.select { _1.verdict == :unavailable }.map(&:name)
        def to_h = { policy: policy, findings: findings.map(&:to_h), passed: passed }.compact
      end

      # The ND types' smallest message, RFC 4861 6.1.1 to 8.1.
      ND_MIN = { 133 => 8, 134 => 16, 135 => 24, 136 => 24, 137 => 40 }.freeze

      module_function

      # Checks +message+, an ICMP or ICMP6. ip: the IPv4 or IPv6 header it
      # came in; first_hop: the receiver's first-hop router for the
      # redirect's destination; subnet: the prefix ("10.0.0.0/24") of the
      # link it arrived on.
      def check(message, policy: :rfc, ip: nil, first_hop: nil, subnet: nil)
        raise ArgumentError, "policy #{policy.inspect}: one of #{POLICIES.join(', ')}" unless POLICIES.include?(policy)

        c = Checker.new(message, policy, ip: ip, first_hop: first_hop, subnet: subnet)
        c.run
        Report.new(policy, c.findings, policy == :lenient ? c.passed : nil)
      end

      # Runs the rules over one message.
      class Checker
        attr_reader :findings, :passed

        def initialize(message, policy, ip:, first_hop:, subnet:)
          @m = message
          @v6 = message.is_a?(ICMP6)
          @policy = policy
          @ip = ip
          @first_hop = first_hop
          @subnet = subnet
          @findings = []
          @passed = []
        end

        def run
          return fail(:truncated, "#{@m.size} octets") if @m.truncated?

          pass(:truncated)
          types
          nd? ? nd : checksum
          if @m.error?
            quote
            extension
          end
          redirect if !@v6 && @m.type == ICMP::REDIRECT
        end

        private

        def nd? = @v6 && ND_MIN.key?(@m.type)

        def fail(name, detail = nil)
          verdict = @policy == :strict && RULES.fetch(name).strict ? :violation : :finding
          @findings << Finding.new(name, verdict, detail)
        end

        def unavailable(name, why) = @findings << Finding.new(name, :unavailable, why)

        def pass(name) = (@passed << name unless @passed.include?(name))

        def check(name, bad, detail = nil)
          bad ? fail(name, detail) : pass(name)
        end

        def types
          known = @m.class::TYPES.key?(@m.type)
          if @v6 && @m.type < 128 && !known
            fail(:unknown_error, "type #{@m.type}")
          else
            check(:unknown_type, !known, "type #{@m.type}")
          end
          check(:deprecated, @m.deprecated?, @m.type_name)
        end

        def checksum(rule = :checksum)
          return unavailable(rule, "a first fragment: the checksum covers octets in later fragments") if more_fragments?

          ok = @v6 ? @m.checksum_ok?(**addresses) : @m.checksum_ok?
          return unavailable(rule, "an ICMPv6 checksum needs the IPv6 source and destination (ip:)") if ok.nil?

          check(rule, !ok, format("0x%04x, computed 0x%04x", @m.checksum.to_i, computed))
        end

        def addresses = @ip ? { src: @ip.src, dst: @ip.dst } : {}

        # Whether ip: says more fragments follow (RFC 791's MF, RFC 8200's M).
        def more_fragments?
          case @ip
          when IPv4 then @ip.mf?
          when IPv6 then @ip.fragment&.dig(:more) == true
          else false
          end
        end

        def computed = @v6 ? @m.computed_checksum(**addresses).to_i : @m.computed_checksum

        def quote
          q = @m.quote
          if q.nil? || q[:ip].nil?
            return fail(@v6 ? :no_upper_layer : :short_quote, q ? q[:unavailable] : "no original datagram")
          end

          inner = q[:ip]
          if @v6
            check(:no_upper_layer, q[:transport].nil?, q[:unavailable])
          else
            data = @m[:original].bytesize - inner.header_length
            check(:short_quote, data < 8, "#{[data, 0].max} octets after the quoted header")
            check(:error_for_fragment, !inner.first_fragment?, "fragment offset #{inner.fragment_offset * 8}")
          end
          t = q[:transport] || {}
          icmp_proto = @v6 ? ICMP6::NEXT_HEADER : 1
          quoted_error = t[:protocol] == icmp_proto && t[:type] &&
                         (@m.class::ERRORS.include?(t[:type]) || (@v6 && t[:type] == ICMP6::REDIRECT))
          check(:error_for_error, quoted_error, "it quotes #{@m.class::TYPES.fetch(t[:type], "type #{t[:type]}")}")
          multicast(inner)
        end

        # RFC 4443 2.4 (e.3) excepts Packet Too Big and Parameter Problem
        # code 2.
        def multicast(inner)
          dst = IPAddr.new(inner.dst)
          to_group = dst.ipv4? ? (dst.to_s == "255.255.255.255" || IPAddr.new("224.0.0.0/4").include?(dst)) : dst.to_s.start_with?("ff")
          excepted = @v6 && (@m.type == ICMP6::PACKET_TOO_BIG || (@m.type == ICMP6::PARAMETER_PROBLEM && @m.code == 2))
          check(:error_for_multicast, to_group && !excepted, "to #{inner.dst}")
        end

        def extension
          return unless @m.class::EXTENDABLE.include?(@m.type)

          len = @m[:length].to_i
          if len.positive?
            check(:extension_past_message, len * @m.class::UNIT > @m[:original].bytesize,
                  "#{len * @m.class::UNIT} octets, #{@m[:original].bytesize} in the message")
          end
          if @m[:extension_octets]
            return fail(:extension_short, "#{Codec.octets(@m[:extension_octets]).bytesize} octets")
          end

          e = @m[:extension] or return
          check(:extension_quote_short, @m[:original].bytesize < 128, "#{@m[:original].bytesize} octets")
          check(:extension_version, e.version != ICMPExtension::VERSION, "version #{e.version}")
          ok = e.checksum_ok?
          check(:extension_checksum, ok == false, format("0x%04x, computed 0x%04x", e.checksum, e.computed_checksum)) unless ok.nil?
          trailing = Codec.octets(e.trailing)
          check(:extension_object_length, !trailing.empty?, "#{trailing.bytesize} octets not read as objects")
        end

        def nd
          checksum(:nd_checksum)
          check(:nd_code, @m.code != 0, "code #{@m.code}")
          check(:nd_short, @m[:short] || @m.size < ND_MIN[@m.type], "#{@m.size} octets, at least #{ND_MIN[@m.type]}")
          # A message short of its fixed part has no options to read.
          options unless @m[:short]
          if @ip
            check(:nd_hop_limit, @ip.hop_limit != 255, "hop limit #{@ip.hop_limit}")
          else
            unavailable(:nd_hop_limit, "needs the IPv6 header (ip:)")
          end
          if [135, 136].include?(@m.type) && @m[:target]
            check(:nd_target_multicast, @m[:target].start_with?("ff"), @m[:target])
          end
          nd_source if [134, 137].include?(@m.type)
          nd_redirect if @m.type == ICMP6::REDIRECT && @m[:destination]
        end

        # RFC 4861 4.6: type, then length in units of 8 octets, 0 invalid.
        def options
          b = Codec.octets(@m[:options] || "")
          at = 0
          while at + 2 <= b.bytesize
            len = b.getbyte(at + 1)
            return fail(:nd_option_length, "option #{b.getbyte(at)} at #{at}, length #{len}") if len.zero? || at + (len * 8) > b.bytesize

            at += len * 8
          end
          return fail(:nd_option_length, "#{b.bytesize - at} octets after the last option") if at != b.bytesize

          pass(:nd_option_length)
        end

        def link_local?(a) = IPAddr.new("fe80::/10").include?(IPAddr.new(a))

        def nd_source
          return unavailable(:nd_source, "needs the IPv6 header (ip:)") unless @ip

          check(:nd_source, !link_local?(@ip.src), "from #{@ip.src}")
        end

        def nd_redirect
          d = @m[:destination]
          t = @m[:target]
          check(:nd_redirect_destination, d.start_with?("ff"), d)
          check(:nd_redirect_target, !(link_local?(t) || IPAddr.new(t) == IPAddr.new(d)), "target #{t}, destination #{d}")
          first_hop(:nd_redirect_not_first_hop)
        end

        def redirect
          check(:redirect_network, [0, 2].include?(@m.code), @m.code_name)
          gw = @m[:gateway]
          if @subnet
            check(:redirect_off_link, !IPAddr.new(@subnet).include?(IPAddr.new(gw)), "#{gw}, not in #{@subnet}")
          else
            unavailable(:redirect_off_link, "needs the subnet it arrived on (subnet:)")
          end
          first_hop(:redirect_not_first_hop)
        end

        def first_hop(rule)
          return unavailable(rule, "needs the receiver's first hop for the destination (first_hop:)") unless @first_hop
          return unavailable(rule, "needs the IP header, for the redirect's source (ip:)") unless @ip

          check(rule, IPAddr.new(@ip.src) != IPAddr.new(@first_hop), "from #{@ip.src}, first hop #{@first_hop}")
        end
      end
    end
  end
end
