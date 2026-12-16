# frozen_string_literal: true

require_relative "../test_helper"
require "json"

# The thin IPv4 and IPv6 headers an ICMP error quotes, and the MPLS label
# stack entry (routescope docs/design/icmp.md and its amendment 3).
class TestIP < Minitest::Test
  include Datalink

  # RFC 791's example-free header, worked out by hand: 20 octets, no
  # options, a 4-octet payload, ttl 64, protocol 1, DF.
  V4 = "4500001812344000400100000a0000010a000002" + "08000000"

  def v4 = IPv4.new(src: "10.0.0.1", dst: "10.0.0.2", protocol: 1, id: 0x1234, flags: IPv4::DF, payload: "08000000")

  def test_ipv4_fields_encode_to_the_layout_with_the_checksum
    octets = v4.encode
    head = [V4].pack("H*")
    head[10, 2] = [Codec.checksum(head.byteslice(0, 20))].pack("n")
    assert_equal head.unpack1("H*"), octets.unpack1("H*")
    assert v4.checksum_ok?
  end

  def test_ipv4_built_four_ways_is_the_same
    octets = v4.encode
    [IPv4.new(octets), IPv4.new(v4.to_hash), IPv4.new(JSON.parse(JSON.generate(v4.to_hash))), IPv4.new(v4)].each do |x|
      assert_equal octets, x.encode
    end
  end

  def test_ipv4_keeps_what_was_read
    octets = v4.encode
    octets[10, 2] = "\xde\xad".b # a wrong checksum
    octets[2, 2] = [999].pack("n") # a total length past the octets
    x = IPv4.new(octets)
    assert_equal octets, x.encode
    refute x.checksum_ok?
    assert_equal 999, x.total_length
  end

  def test_ipv4_options_are_kept_and_a_cut_header_still_parses
    with = IPv4.new(src: "1.1.1.1", dst: "2.2.2.2", options: "01010101", payload: "aabb")
    assert_equal 6, with.to_hash[:ihl]
    assert_equal 24, with.header_length
    cut = with.encode.byteslice(0, 22) # inside the options
    assert_equal cut, IPv4.new(cut).encode
    assert_raises(ParseError) { IPv4.new("\x45".b * 19) }
  end

  def test_ipv4_words
    assert_equal "IP 10.0.0.1 > 10.0.0.2", v4.to_s
    assert_equal "IP (tos 0x0, ttl 64, id 4660, offset 0, flags [DF], proto ICMP (1), length 24)", v4.to_verbose
  end

  def test_ipv6_round_trip_and_four_ways
    ip = IPv6.new(src: "fd00::1", dst: "fd00::2", next_header: 58, hop_limit: 255, flow_label: 0x12345, payload: "8000")
    octets = ip.encode
    assert_equal 42, octets.bytesize
    assert_equal "60012345000" + "23aff", octets.unpack1("H*")[0, 16]
    [IPv6.new(octets), IPv6.new(ip.to_hash), IPv6.new(ip)].each { assert_equal octets, _1.encode }
    assert_raises(ParseError) { IPv6.new("\x60".b * 39) }
  end

  # RFC 8200 section 4: the walk to the upper layer.
  def test_ipv6_walks_its_extension_headers
    hbh = "3a00" + "010400000000" # next ICMPv6, 8 octets, a PadN
    ip = IPv6.new(src: "::1", dst: "::2", next_header: IPv6::HOP_BY_HOP, payload: hbh + "80000000")
    c = ip.chain
    assert_equal 58, c[:protocol]
    assert_equal 8, c[:offset]
    assert_equal [[0, 0, 8]], c[:headers]
    assert_equal ["Hop-by-Hop Options"], ip.extension_fields(0).map { _1[:name] }

    frag = "3a00" + "0009" + "00000001" # offset 1, so not the first
    c = IPv6.new(src: "::1", dst: "::2", next_header: IPv6::FRAGMENT, payload: frag).chain
    assert_nil c[:protocol]
    assert_match(/not the first|other than the first/, c[:unavailable])

    c = IPv6.new(src: "::1", dst: "::2", next_header: IPv6::HOP_BY_HOP, payload: "3a01").chain
    assert_match(/cut short/, c[:unavailable])
    c = IPv6.new(src: "::1", dst: "::2", next_header: 50, payload: "00" * 8).chain
    assert_match(/not walked/, c[:unavailable])
  end

  def test_mpls_entry_and_stack
    e = MPLS.new(label: 17_003, tc: 0, bottom: false, ttl: 63)
    assert_equal "0426b03f", e.to_shex
    assert_equal "(label 17003, tc 0, ttl 63)", e.to_s
    [MPLS.new(e.encode), MPLS.new(e.to_hash), MPLS.new(e)].each { assert_equal e.encode, _1.encode }
    s = MPLS.new(label: 16, bottom: true, ttl: 63)
    entries, rest = MPLS.stack(e.encode + s.encode + "\x45abc".b)
    assert_equal [17_003, 16], entries.map(&:label)
    assert_equal "\x45abc".b, rest
    assert_equal "(label 17003, tc 0, ttl 63) (label 16, tc 0, [S], ttl 63)", MPLS.words(entries)
    entries, rest = MPLS.stack(e.encode + e.encode)
    assert_equal 2, entries.size
    assert_nil rest
  end
end
