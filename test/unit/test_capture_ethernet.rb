# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture/ethernet"
require "open3"

# Capture.ethernet: a frame's fields wherever it sits, as the frame
# inside a VTEP's packet (routescope docs/design/vtep-capture.md).
class TestCaptureEthernet < Minitest::Test
  include Datalink

  A = "aa:bb:cc:dd:ee:01"
  B = "aa:bb:cc:dd:ee:02"

  def leaves(fields) = fields.flat_map { _1[:children] ? leaves(_1[:children]) : [_1] }

  # The leaves cover the frame once, in order, from +offset+, and each
  # holds the octets at its place.
  def assert_covers(octets, fields, offset)
    at = offset
    leaves(fields).each do |f|
      assert_equal at, f[:offset], f[:name]
      wire = octets.byteslice(f[:offset] - offset, f[:length])
      expect = f[:value].is_a?(Integer) ? wire.unpack1(f[:length] == 1 ? "C" : "n") : wire.unpack1("H*")
      assert_equal expect, f[:value], f[:name]
      at += f[:length]
    end
    assert_equal offset + octets.bytesize, at
  end

  def arp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2")

  def qinq(frame, outer_tci)
    frame[0, 12] + [EtherType::QINQ, outer_tci].pack("nn") + frame[12..]
  end

  def test_an_arp_frame_inside_another_packet
    octets = ARP.request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode(pad: true)
    r = Capture.ethernet(octets, 50)
    assert_equal %w[Ethernet ARP padding], r[:fields].map { _1[:name] }
    assert_equal [50, 14], r[:fields][0].values_at(:offset, :length)
    assert_equal [64, 28], r[:fields][1].values_at(:offset, :length)
    assert_equal [92, 18], r[:fields][2].values_at(:offset, :length)
    assert_covers octets, r[:fields], 50
    assert_equal "ARP, Request who-has 10.0.12.2 tell 10.0.12.1", r[:resolution]
    assert_equal "#{A} > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 60", r[:summary]
    assert_equal [EtherType::ARP, 64], r.values_at(:ether_type, :payload_offset)
    assert_empty r[:errors]
  end

  def test_another_payload_is_left_to_the_caller
    octets = Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, payload: "\x45".b * 20).encode
    r = Capture.ethernet(octets, 8)
    assert_equal %w[Ethernet data], r[:fields].map { _1[:name] }
    assert_equal [22, 20], r[:fields][1].values_at(:offset, :length)
    assert_covers octets, r[:fields], 8
    assert_nil r[:resolution]
    assert_empty r[:errors]
    assert_equal [EtherType::IPV4, 22], r.values_at(:ether_type, :payload_offset)
    assert_equal "#{A} > #{B}, ethertype IPv4 (0x0800), length 34", r[:summary]
  end

  def test_one_tag_and_two
    one = Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, vlan_id: 100, payload: "\x45".b * 20).encode
    r = Capture.ethernet(one)
    assert_equal ["destination", "source", "VLAN tag", "ethertype"], r[:fields][0][:children].map { _1[:name] }
    assert_equal ["VLAN tag", 12, "VLAN 100"], r[:fields][0][:children][2].values_at(:name, :offset, :show)
    assert_equal 18, r[:payload_offset]
    assert_covers one, r[:fields], 0
    assert_equal "#{A} > #{B}, ethertype 802.1Q (0x8100), length 38: vlan 100, p 0, ethertype IPv4 (0x0800)",
                 r[:summary]

    two = qinq(Frame.new(dst: B, src: A, ether_type: EtherType::ARP, vlan_id: 200, payload: arp).encode, (5 << 13) | 10)
    r = Capture.ethernet(two)
    assert_equal ["VLAN 10", "VLAN 200"], r[:fields][0][:children].select { _1[:name] == "VLAN tag" }.map { _1[:show] }
    assert_equal [EtherType::ARP, 22], r.values_at(:ether_type, :payload_offset)
    assert_equal "ARP", r[:fields][1][:name]
    assert_covers two, r[:fields], 0
    assert_equal "#{A} > #{B}, ethertype 802.1Q-QinQ (0x88a8), length #{two.bytesize}: vlan 10, p 5, " \
                 "ethertype 802.1Q (0x8100), vlan 200, p 0, ethertype ARP (0x0806)", r[:summary]
  end

  def test_an_802_3_frame
    octets = Frame.ieee_802_3(dst: B, src: A, payload: "\xfe\xfe\x03".b + ("\0".b * 40)).encode
    r = Capture.ethernet(octets)
    assert_equal ["length", 43, "43 (802.3)"], r[:fields][0][:children].last.values_at(:name, :value, :show)
    assert_equal "#{A} > #{B}, 802.3, length 43", r[:summary]
    assert_equal 43, r[:ether_type]
    assert_covers octets, r[:fields], 0
  end

  def test_an_unknown_ethertype
    octets = Frame.new(dst: B, src: A, ether_type: 0x1234, payload: "x" * 30).encode
    assert_equal "#{A} > #{B}, ethertype Unknown (0x1234), length 44", Capture.ethernet(octets)[:summary]
  end

  def test_cut_short
    r = Capture.ethernet("\xff".b * 10, 50)
    assert_equal [["data", 50, 10]], r[:fields].map { _1.values_at(:name, :offset, :length) }
    assert_equal ["Ethernet header: needs 14 octets, the frame has 10"], r[:errors]
    assert_nil r[:ether_type]
    assert_nil r[:payload_offset]
    assert_empty Capture.ethernet("".b)[:fields]

    full = ARP.request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode
    r = Capture.ethernet(full.byteslice(0, 30))
    assert_equal "ARP, Request, truncated", r[:resolution]
    assert_equal ["ARP: 16 octets, its addresses need 28"], r[:errors]
  end

  # The summary is tcpdump -e's line up to its payload, on the same
  # frames. Skipped where tcpdump is not installed.
  def test_the_summary_is_tcpdumps
    tcpdump = ["/usr/bin/tcpdump", "/usr/sbin/tcpdump"].find { File.executable?(_1) } or skip "tcpdump is not installed"
    frames = [
      arp.to_frame.encode,
      Frame.new(dst: B, src: A, ether_type: EtherType::IPV6, payload: "\0".b * 46).encode,
      Frame.new(dst: B, src: A, ether_type: EtherType::MPLS, payload: "\0".b * 46).encode,
      Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, vlan_id: 100, payload: "\0".b * 20).encode,
      qinq(Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, vlan_id: 200, payload: "\0".b * 20).encode, 10),
      Frame.ieee_802_3(dst: B, src: A, payload: "\xfe\xfe\x03".b + ("\0".b * 40)).encode
    ]
    pcap = [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 1].pack("VvvVVVV") +
           frames.map { [1, 0, _1.bytesize, _1.bytesize].pack("VVVV") + _1 }.join
    # stdin: some hosts' AppArmor keeps tcpdump from files.
    out, err, status = Open3.capture3(tcpdump, "-nn", "-e", "-r", "-", stdin_data: pcap, binmode: true)
    assert status.success?, err
    lines = out.lines.grep(/\A\d/).map { _1.split(" ", 2).last }
    assert_equal frames.size, lines.size
    frames.zip(lines).each do |f, line|
      summary = Capture.ethernet(f)[:summary]
      assert line.start_with?(summary), "#{summary.inspect} begins #{line.inspect}"
    end
  end
end
