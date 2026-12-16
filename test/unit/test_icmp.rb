# frozen_string_literal: true

require_relative "../test_helper"
require "json"

# ICMP and ICMP6, built four ways, round-tripped byte for byte, and read
# as RFC 792, 4443, 4884, 4950, 5837 and 8335 lay them out (routescope
# docs/design/icmp.md, "The codec").
class TestICMP < Minitest::Test
  include Datalink

  def quote4(proto: 17, payload: "82860026000f0000")
    IPv4.new(src: "10.0.0.10", dst: "10.0.2.1", protocol: proto, ttl: 1, payload: payload)
  end

  def four_ways(msg, **enc)
    octets = msg.encode(**enc)
    hash = msg.to_hash
    [msg.class.new(octets), msg.class.new(hash), msg.class.new(JSON.parse(JSON.generate(hash))), msg.class.new(msg)]
      .each { assert_equal octets.unpack1("H*"), _1.encode(**enc).unpack1("H*") }
    octets
  end

  # RFC 792, Echo or Echo Reply Message: type 8, code 0, the checksum,
  # identifier, sequence number, data.
  def test_echo_request_against_the_layout
    m = ICMP.new(type: ICMP::ECHO_REQUEST, id: 0x1234, seq: 1, data: "61626364")
    octets = four_ways(m)
    want = ["0800" "0000" "1234" "0001" "61626364"].pack("H*")
    want[2, 2] = [Codec.checksum(want)].pack("n")
    assert_equal want, octets
    assert m.checksum_ok?
    assert_equal "echo request, id 4660, seq 1, length 12", m.to_s
  end

  def test_a_wrong_checksum_is_kept_and_reported
    octets = ICMP.new(type: 0, id: 1, seq: 2).encode
    octets[2, 2] = "\x00\x01".b
    m = ICMP.new(octets)
    assert_equal octets, m.encode
    refute m.checksum_ok?
    assert_equal 1, m.checksum
  end

  # RFC 1191 section 4: the next-hop MTU in the low 16 bits; RFC 792: the
  # quoted header and eight octets, which reach the UDP ports.
  def test_fragmentation_needed_quotes_its_datagram
    m = ICMP.new(type: 3, code: 4, mtu: 1400, original: quote4)
    four_ways(m)
    q = m.quote
    assert_equal "10.0.2.1", q[:ip].dst
    assert_equal({ protocol: 17, src_port: 33_414, dst_port: 38, length: 15, octets: 8 }, q[:transport])
    assert_equal "10.0.2.1 unreachable - need to frag (mtu 1400), length 36", m.to_s
    assert_equal 0, m[:length]
  end

  # RFC 4884 section 4.1: with an extension, the datagram is padded to
  # 128 octets in 32-bit words and its length set; section 7: the header,
  # version 2, its checksum.
  def test_an_extension_after_the_original_datagram
    obj = ICMPExtensionObject.interface_information(role: 0, ifindex: 2, address: "10.0.1.2", name: "e0", mtu: 1400)
    m = ICMP.new(type: 11, code: 0, original: quote4(proto: 1, payload: "0800f7ff00010001"),
                 extension: ICMPExtension.new(objects: [obj]))
    assert_equal 32, m[:length]
    assert_equal 128, m[:original].bytesize
    octets = four_ways(m)
    back = ICMP.new(octets)
    assert back[:extension].checksum_ok?
    i = back[:extension].objects.first.interface
    assert_equal({ role: 0, short: false, ifindex: 2, afi: 1, address: "10.0.1.2", name_length: 4, name: "e0",
                   mtu: 1400 }, i)
    assert_equal 15, back[:extension].objects.first.c_type
  end

  # RFC 4884 section 5.4: a length of zero is no extension, whatever
  # follows; section 4.6: an ICMPv6 Parameter Problem has no length.
  def test_where_the_original_datagram_ends
    long = quote4.encode + ("\x00".b * 120) + ICMPExtension.new(objects: []).encode
    m = ICMP.new(ICMP.new(type: 11, length: 0, original: long).encode)
    assert_nil m[:extension]
    assert_equal long, m[:original]
    pp = ICMP6.new(type: 4, code: 0, pointer: 40, original: "60" + "00" * 60)
    octets = pp.encode(src: "fd00::1", dst: "fd00::2")
    back = ICMP6.new(octets)
    assert_equal 40, back[:pointer]
    assert_nil back[:extension]
    assert_equal 61, back[:original].bytesize
  end

  # RFC 4950 section 5: the label stack as it arrived.
  def test_an_mpls_label_stack_object
    obj = ICMPExtensionObject.mpls([MPLS.new(label: 17_003, ttl: 1), MPLS.new(label: 16, bottom: true, ttl: 1)])
    assert_equal "000c0101" + "0426b001" + "00010101", obj.to_shex
    m = ICMP.new(type: 11, original: quote4, extension: ICMPExtension.new(objects: [obj]))
    back = ICMP.new(four_ways(m))
    o = back[:extension].objects.first
    assert_equal [17_003, 16], o.labels.map(&:label)
    assert_equal "MPLS (label 17003, tc 0, ttl 1) (label 16, tc 0, [S], ttl 1)", o.to_s
  end

  # RFC 8335 sections 2 and 3.
  def test_extended_echo
    req = ICMP.new(type: 42, id: 7, seq: 3, local: true,
                   extension: ICMPExtension.new(objects: [ICMPExtensionObject.interface_identification(name: "eth1")]))
    back = ICMP.new(four_ways(req))
    assert back[:local]
    assert_equal({ by: "name", name: "eth1" }, back[:extension].objects.first.identification)
    rep = ICMP6.new(type: 161, code: 0, id: 7, seq: 3, active: true, ipv6: true, state: 0)
    back = ICMP6.new(four_ways(rep, src: "fd00::1", dst: "fd00::2"))
    assert back[:active]
    refute back[:ipv4]
    assert_equal "extended echo reply, id 7, seq 3, no error, length 8", back.to_s
  end

  # RFC 4443 section 2.3: the checksum over the pseudo-header.
  def test_icmpv6_checksum_needs_the_addresses
    m = ICMP6.new(type: 128, id: 1, seq: 1)
    assert_raises(ArgumentError) { m.encode }
    octets = m.encode(src: "fd00::1", dst: "fd00::2")
    back = ICMP6.new(octets)
    assert_nil back.checksum_ok?
    assert back.checksum_ok?(src: "fd00::1", dst: "fd00::2")
    refute back.checksum_ok?(src: "fd00::1", dst: "fd00::3")
  end

  # RFC 4861 section 4: fixed fields, options kept as octets.
  def test_neighbor_discovery
    na = ICMP6.new(type: 136, router: true, solicited: true, override: true, target: "fd00::1",
                   options: "020106c57f76b3f9")
    back = ICMP6.new(four_ways(na, src: "fd00::1", dst: "fd00::10"))
    assert_equal "fd00::1", back[:target]
    assert back[:router]
    assert_equal "020106c57f76b3f9", Codec.hex(back[:options])
    rd = ICMP6.new(type: 137, target: "fe80::1", destination: "fd00:50::1")
    assert_equal "redirect, fd00:50::1 to fe80::1, length 40", rd.to_s
    short = ICMP6.new(ICMP6.new(type: 135, checksum: 0, options: "").encode.byteslice(0, 12))
    assert short[:short]
  end

  def test_deprecated_and_unknown_types_round_trip
    mask = ICMP.new(type: 17, rest: "00010002", data: "ffffff00")
    assert mask.deprecated?
    four_ways(mask)
    odd = ICMP.new(ICMP.new(type: 200, code: 9, rest: "deadbeef", data: "0102").encode)
    assert_equal "deadbeef", odd[:rest]
    assert_equal "type 200", odd.type_name
    cut = ICMP.new("\x08\x00\x12\x34\x00".b)
    assert cut.truncated?
    assert_equal "\x08\x00\x12\x34\x00".b, cut.encode
    assert_raises(ParseError) { ICMP.new("\x08\x00\x12".b) }
  end

  # A quote that stops short is read as far as it goes, never guessed.
  def test_a_short_quote
    m = ICMP.new(type: 3, code: 3, original: quote4.encode.byteslice(0, 22))
    q = m.quote
    assert_equal({ protocol: 17, octets: 2 }, q[:transport])
    m = ICMP.new(type: 3, code: 3, original: "4500")
    assert_nil m.quote[:ip]
    assert_match(/fewer than 20/, m.quote[:unavailable])
    v6 = ICMP6.new(type: 1, code: 4, original: IPv6.new(src: "::1", dst: "::2", next_header: 0, payload: "11").encode)
    assert_match(/cut short/, v6.quote[:unavailable])
  end

  # The property: any octets from 4 up parse, and encode gives them back.
  def test_any_octets_round_trip
    rng = Random.new(4884)
    types4 = ICMP::TYPES.keys + [1, 99]
    types6 = ICMP6::TYPES.keys + [5, 200]
    500.times do
      [[ICMP, types4], [ICMP6, types6]].each do |klass, types|
        octets = [types.sample(random: rng), rng.rand(256)].pack("CC") + rng.bytes(rng.rand(2..200))
        octets[8, 1] = [rng.rand(64)].pack("C") if octets.bytesize > 8 && rng.rand < 0.3
        m = klass.new(octets)
        assert_equal octets.unpack1("H*"), m.encode.unpack1("H*"), "#{klass} #{octets.unpack1('H*')}"
        # Every reader answers, whatever came: nothing raises.
        assert_kind_of String, m.to_s
        assert_kind_of Hash, m.to_hash
        assert_equal m.size, m.to_capture(0)[:length]
        assert_kind_of ICMP::Validation::Report, ICMP::Validation.check(m)
      end
    end
  end

  # The property, from fields: what to_hash gives builds the same octets.
  def test_random_fields_round_trip
    rng = Random.new(792)
    300.times do
      m = ICMP.new(type: [0, 8, 13].sample(random: rng), code: 0, id: rng.rand(65_536), seq: rng.rand(65_536),
                   data: rng.bytes(rng.rand(0..64)))
      four_ways(m)
      e = ICMP.new(type: [3, 11, 12].sample(random: rng), code: rng.rand(16), original: rng.bytes(rng.rand(20..140)),
                   extension: rng.rand < 0.5 ? ICMPExtension.new(objects: [ICMPExtensionObject.mpls([MPLS.new(label: rng.rand(1 << 20), bottom: true)])]) : nil)
      four_ways(e)
    end
  end

  def test_capture_fields_cover_the_message
    m = ICMP.new(type: 3, code: 3, original: quote4)
    f = m.to_capture(34)
    assert_equal ["ICMP", 34, m.size], [f[:name], f[:offset], f[:length]]
    names = f[:children].map { _1[:name] }
    assert_equal ["type", "code", "checksum", "unused", "length", "MTU", "original datagram"], names
    od = f[:children].last
    assert_equal 42, od[:offset]
    assert_equal %w[IPv4 UDP], od[:children].map { _1[:name] }
  end
end
