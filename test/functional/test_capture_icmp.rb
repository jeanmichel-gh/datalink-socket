# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture"
require "stringio"
require "json"
require "open3"
require "tmpdir"

# datalink-capture --protocol icmp on pcap files: the JSON lines
# routescope reads (routescope docs/design/icmp.md, "Capture", and
# amendment 3). No privileges. One test runs the default filters through
# tcpdump -r where it is installed, and skips that part where it is not.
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

  # Fragments past the first carry no ICMP header, and are kept: on a
  # named interface by tcpdump's filter, on "any" by the helper's
  # post-filter too, labelled or not. On routescope's path-mtu lab, r1's
  # capture on "any" showed only first fragments (2026-12-16).
  def test_fragments_are_kept_labelled_or_not
    eth = %w[fragments fragments6].flat_map do |name|
      Capture::Pcap.new(File.open(File.join(DIR, "#{name}.pcap"), "rb")).each.map(&:data)
    end
    label = MPLS.new(label: 16, bottom: true, ttl: 63).encode
    eth << (eth[2].byteslice(0, 12) + [EtherType::MPLS].pack("n") + label + eth[2].byteslice(14..))
    sll = eth.map { [0, 1, 6].pack("nnn") + _1.byteslice(6, 6) + "\0\0".b + _1.byteslice(12..) }
    want = ["IP 10.0.0.10 > 10.0.2.1: ICMP echo request", "IP 10.0.2.1 > 10.0.0.10: ICMP echo reply",
            "IP 10.0.2.1 > 10.0.0.10: ip-proto-1",
            "IP6 fd00::10 > fd00::1: frag (0|1448) ICMP6, echo request", "IP6 fd00::10 > fd00::1: frag (1448|160)",
            "IP6 fd00::1 > fd00::10: frag (0|1448) ICMP6, echo reply", "IP6 fd00::1 > fd00::10: frag (1448|160)",
            "MPLS (label 16, tc 0, [S], ttl 63) IP 10.0.2.1 > 10.0.0.10: ip-proto-1"]
    Dir.mktmpdir do |dir|
      runs = [[eth, 1, Capture::FILTER_ICMP, []], [sll, 113, Capture::FILTER_ICMP_ANY, %w[-i any]]]
      runs.each do |frames, link, filter, argv|
        path = File.join(dir, "#{link}.pcap")
        pcap = pcap(frames, link)
        if (kept = through_tcpdump(pcap, filter))
          assert_equal frames.size, Capture::Pcap.new(StringIO.new(kept)).each.count,
                       "tcpdump keeps every fragment: #{filter}"
        end
        File.binwrite(path, pcap)
        status, lines = run_capture("--protocol", "icmp", *argv, "-r", path)
        assert_equal 0, status
        packets = lines.drop(1).map { _1["packet"] }
        assert_equal want.size, packets.size, argv.inspect
        packets.zip(want).each { |p, w| assert p["summary"].start_with?(w), "#{p['summary']} is not #{w}" }
        assert_equal [[]] * want.size, packets.map { _1["errors"] }
        later = packets.find { _1["summary"].end_with?("ip-proto-1") }
        assert_equal "octets 1376 to 1479 of the ICMP message", later["fields"].last["show"]
      end
    end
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

  private

  # A pcap of +frames+ on link type +link+.
  def pcap(frames, link)
    [0xa1b2c3d4, 2, 4, 0, 0, 65_535, link].pack("VvvVVVV") +
      frames.map { [1, 0, _1.bytesize, _1.bytesize].pack("VVVV") + _1 }.join
  end

  # What tcpdump keeps of +pcap+ under +filter+, nil where tcpdump is not
  # installed. stdin and stdout: some hosts' AppArmor keeps tcpdump from files.
  def through_tcpdump(pcap, filter)
    bin = (ENV["PATH"].split(":").map { File.join(_1, "tcpdump") } + %w[/usr/sbin/tcpdump /usr/bin/tcpdump])
          .find { File.executable?(_1) } or return nil
    kept, err, status = Open3.capture3(bin, "-r", "-", "-w", "-", *filter.split, stdin_data: pcap, binmode: true)
    assert status.success?, err
    kept
  end
end
