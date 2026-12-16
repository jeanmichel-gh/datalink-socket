# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture"
require "stringio"
require "json"

# datalink-capture --protocol icmp on pcap files: the JSON lines
# routescope reads (routescope docs/design/icmp.md, "Capture", and
# amendment 3). No privileges: no tcpdump.
class TestCaptureICMP < Minitest::Test
  include Datalink

  DIR = File.expand_path("../fixtures/icmp", __dir__)

  def run_capture(*argv)
    out = StringIO.new
    status = Capture.run(["capture", *argv], out: out)
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def test_icmp_on_the_labelled_capture
    status, lines = run_capture("--protocol", "icmp", "-r", File.join(DIR, "l3vpn-pe1-eth1.pcap"))
    assert_equal 0, status
    assert_equal Capture::FILTER_ICMP, lines.first["capture"]["filter"]
    assert_equal "frame", lines.first["capture"]["unit"]
    packets = lines.drop(1).map { _1["packet"] }
    assert_equal (1..6).to_a, packets.map { _1["seq"] }
    first = packets.first
    assert_equal %w[Ethernet MPLS IPv4 ICMP], first["fields"].map { _1["name"] }
    assert_equal [17_003, 16], first["fields"][1]["children"].map { _1["value"] }
    assert_equal "MPLS (label 17003, tc 0, ttl 63) (label 16, tc 0, [S], ttl 63) IP 172.16.1.1 > 172.16.2.1: " \
                 "ICMP echo request, id 59616, seq 1, length 64", first["summary"]
    assert_equal [24_000], packets[1]["fields"][1]["children"].map { _1["value"] }
  end

  # Bare stays ARP: the helpers before the selector, and routescope's ARP
  # capture, call it so (routescope docs/design/icmp.md, "The capture
  # selector").
  def test_bare_stays_arp
    status, lines = run_capture("-r", File.join(DIR, "echo.pcap"))
    assert_equal 0, status
    assert_equal Capture::FILTER, lines.first["capture"]["filter"]
    assert_equal "not ARP or RARP", lines[1]["packet"]["summary"]
  end

  def test_a_protocol_not_known_is_refused
    status, lines = run_capture("--protocol", "ospf", "-r", File.join(DIR, "echo.pcap"))
    assert_equal 1, status
    assert_match(/invalid argument: --protocol ospf/, lines.first["error"])
  end

  def test_the_filters
    assert_equal Capture::FILTER_ICMP, Capture.filter("eth1", "icmp")
    assert_equal Capture::FILTER_ICMP_ANY, Capture.filter("any", "icmp")
    assert_equal Capture::FILTER, Capture.filter("eth1")
    assert_equal %w[tcpdump -U -n -s 0 -y LINUX_SLL -w - -i any icmp or icmp6 or ether proto 0x8847 or ether proto 0x8848],
                 Capture.tcpdump(interface: "any", filter: Capture::FILTER_ICMP_ANY)
  end

  # Linux cooked capture v1, as tcpdump -y LINUX_SLL writes on any: the
  # 16-octet header, then the labelled packet.
  def test_cooked_frames_and_the_any_post_filter
    eth = Capture::Pcap.new(File.open(File.join(DIR, "l3vpn-pe1-eth1.pcap"), "rb")).each.first.data
    sll = [0, 1, 6].pack("nnn") + eth.byteslice(6, 6) + "\x00\x00".b + [EtherType::MPLS].pack("n") + eth.byteslice(14..)
    d = Capture::IcmpDissect.new(sll, link: "sll")
    assert d.icmp?
    assert_equal ["Linux cooked capture", "MPLS", "IPv4", "ICMP"], d.to_h[:fields].map { _1[:name] }
    arp = Capture::IcmpDissect.new(sll.byteslice(0, 14) + [EtherType::ARP].pack("n") + ("\x00".b * 28), link: "sll")
    refute arp.icmp?
    assert_equal ["ethertype 0x0806 is not IPv4, IPv6 or MPLS"], arp.to_h[:errors]
  end

  def test_frames_that_do_not_hold_icmp_say_why
    eth = ("\x02".b * 12) + [EtherType::IPV4].pack("n")
    udp = IPv4.new(src: "1.1.1.1", dst: "2.2.2.2", protocol: 17, payload: "0001000200080000").encode
    d = Capture::IcmpDissect.new(eth + udp)
    refute d.icmp?
    assert_equal ["IP protocol 17 is not ICMP"], d.to_h[:errors]
    assert_equal %w[Ethernet IPv4 data], d.to_h[:fields].map { _1[:name] }

    short = Capture::IcmpDissect.new(eth + "\x45\x00".b)
    assert_match(/fewer than 20/, short.to_h[:errors].first)

    bottomless = ("\x02".b * 12) + [EtherType::MPLS].pack("n") + MPLS.new(label: 5).encode
    d = Capture::IcmpDissect.new(bottomless)
    assert_match(/before a label with the bottom of stack bit/, d.to_h[:errors].first)

    # The fields cover the frame: the padding after a short ICMP is its own.
    echo = IPv4.new(src: "1.1.1.1", dst: "2.2.2.2", protocol: 1, payload: ICMP.new(type: 8, id: 1, seq: 1)).encode
    d = Capture::IcmpDissect.new(eth + echo + ("\x00".b * 18))
    assert_equal %w[Ethernet IPv4 ICMP padding], d.to_h[:fields].map { _1[:name] }
    assert_equal [], d.to_h[:errors]
  end
end
