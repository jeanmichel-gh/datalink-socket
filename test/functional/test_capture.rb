# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture"
require "datalink/backends/pcap_file"
require "stringio"
require "tmpdir"
require "open3"

# datalink-capture on pcap files: the JSON lines routescope reads
# (routescope docs/design/arp-capture.md). No privileges: no tcpdump.
class TestCapture < Minitest::Test
  include Datalink

  A = "aa:bb:cc:dd:ee:01"
  B = "aa:bb:cc:dd:ee:02"

  def lines(path)
    out = StringIO.new
    status = Capture.run(["capture", "-r", path], out: out)
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def packets(frames)
    Dir.mktmpdir do |dir|
      path = File.join(dir, "arp.pcap")
      w = Backends::PcapFile.new(path, mode: :write).open
      frames.each { w.send(_1) }
      w.close
      status, out = lines(path)
      assert_equal 0, status
      assert_equal({ "interface" => nil, "file" => path, "link" => "ethernet", "filter" => Capture::FILTER,
                     "unit" => "frame" }, out.first["capture"])
      out.drop(1).map { _1["packet"] }
    end
  end

  def test_a_pcap_round_trip
    req = ARP.request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2")
    rep = ARP.reply(sender_mac: B, sender_ip: "10.0.12.2", target_mac: A, target_ip: "10.0.12.1")
    rreq = RARP.request(sender_mac: A, target_mac: A)
    got = packets([req.encode(pad: true), rep.encode, rreq.encode])
    assert_equal [1, 2, 3], got.map { _1["seq"] }
    assert_equal ["ARP, Request who-has 10.0.12.2 tell 10.0.12.1", "ARP, Reply 10.0.12.2 is-at #{B}",
                  "RARP, Reverse Request who-is #{A} tell #{A}"], got.map { _1["summary"] }
    assert_equal [[], [], []], got.map { _1["errors"] }
    first = got.first
    assert_equal 60, first["length"]
    assert_equal req.encode(pad: true).unpack1("H*"), first["hex"]
    assert_match(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z\z/, first["time"])
    assert_equal %w[Ethernet ARP padding], first["fields"].map { _1["name"] }
    eth = first["fields"][0]
    assert_equal "#{A} > ff:ff:ff:ff:ff:ff", eth["show"]
    assert_equal "0x0806 ARP", eth["children"].last["show"]
    assert_equal [14, 28], first["fields"][1].values_at("offset", "length")
    assert_equal [42, 18], first["fields"][2].values_at("offset", "length")
  end

  def test_vlan_tagged
    f = Frame.new(dst: MAC.broadcast, src: A, ether_type: EtherType::ARP, vlan_id: 100,
                  payload: ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2"))
    got = packets([f.encode]).first
    eth = got["fields"][0]
    assert_equal ["VLAN tag", 12, "VLAN 100"], eth["children"][2].values_at("name", "offset", "show")
    assert_equal 18, eth["length"]
    assert_equal 18, got["fields"][1]["offset"]
    assert_equal "ARP, Request who-has 10.0.12.2 tell 10.0.12.1", got["summary"]
  end

  def test_not_arp
    f = Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, payload: "\x45".b * 20)
    got = packets([f.encode]).first
    assert_equal "not ARP or RARP", got["summary"]
    assert_equal ["ethertype 0x0800 is not ARP or RARP"], got["errors"]
    assert_equal %w[Ethernet data], got["fields"].map { _1["name"] }
  end

  def test_cut_short_frames
    full = ARP.request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode
    got = packets([full.byteslice(0, 30), full.byteslice(0, 10)])
    assert_equal "ARP, Request, truncated", got[0]["summary"]
    assert_equal ["ARP: 16 octets, its addresses need 28"], got[0]["errors"]
    assert_equal ["Ethernet header: needs 14 octets, the frame has 10"], got[1]["errors"]
    assert_equal [["data", 0, 10]], got[1]["fields"].map { _1.values_at("name", "offset", "length") }
  end

  # tcpdump -i any writes Linux cooked capture, link type 113, in
  # nanoseconds when asked: read both.
  def test_linux_cooked_capture
    arp = ARP.new_reply(sender_mac: B, sender_ip: "10.0.12.2", target_mac: A, target_ip: "10.0.12.1").encode
    sll = [0, 1, 6].pack("nnn") + MAC.new(B).encode + "\0\0".b + [EtherType::ARP].pack("n")
    pcap = [0xa1b23c4d, 2, 4, 0, 0, 65_535, 113].pack("VvvVVVV") +
           [1_700_000_000, 123_456_789, 44, 44].pack("VVVV") + sll + arp
    Dir.mktmpdir do |dir|
      path = File.join(dir, "any.pcap")
      File.binwrite(path, pcap)
      status, out = lines(path)
      assert_equal 0, status
      assert_equal "sll", out[0]["capture"]["link"]
      got = out[1]["packet"]
      assert_equal "2023-11-14T22:13:20.123456Z", got["time"]
      assert_equal %w[Linux\ cooked\ capture ARP], got["fields"].map { _1["name"] }
      assert_equal 16, got["fields"][1]["offset"]
      assert_equal "ARP, Reply 10.0.12.2 is-at #{B}", got["summary"]
    end
  end

  # The filter as tcpdump runs it: reading a pcap with -r skips tcpdump,
  # so these frames go through tcpdump first. ARP and RARP untagged, under
  # one VLAN tag and under two (QinQ) are kept; IPv4, tagged or not, is
  # not. Skipped where tcpdump is not installed.
  def tcpdump
    found = ENV["PATH"].split(":").map { File.join(_1, "tcpdump") }.find { File.executable?(_1) }
    found ||= ["/usr/sbin/tcpdump", "/usr/bin/tcpdump"].find { File.executable?(_1) }
    found or skip "tcpdump is not installed"
  end

  # The frames tcpdump keeps of +pcap+ under +filter+, as a pcap.
  def through_tcpdump(pcap, filter)
    # stdin and stdout: some hosts' AppArmor keeps tcpdump from files.
    kept, err, status = Open3.capture3(tcpdump, "-r", "-", "-w", "-", *filter.split, stdin_data: pcap, binmode: true)
    assert status.success?, err
    kept
  end

  def test_tcpdump_keeps_tagged_frames

    arp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2")
    rarp = RARP.new_request(sender_mac: A, target_mac: A)
    tag = ->(f, outer) { f[0, 12] + [0x88a8, outer].pack("nn") + f[12..] }
    frames = [
      arp.to_frame.encode, rarp.to_frame.encode,
      Frame.new(dst: MAC.broadcast, src: A, ether_type: EtherType::ARP, vlan_id: 100, payload: arp).encode,
      Frame.new(dst: MAC.broadcast, src: A, ether_type: EtherType::RARP, vlan_id: 100, payload: rarp).encode,
      tag.(Frame.new(dst: MAC.broadcast, src: A, ether_type: EtherType::ARP, vlan_id: 200, payload: arp).encode, 10),
      tag.(Frame.new(dst: MAC.broadcast, src: A, ether_type: EtherType::RARP, vlan_id: 200, payload: rarp).encode, 10),
      Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, payload: "\x45".b * 20).encode,
      Frame.new(dst: B, src: A, ether_type: EtherType::IPV4, vlan_id: 100, payload: "\x45".b * 20).encode
    ]
    Dir.mktmpdir do |dir|
      path = File.join(dir, "tagged.pcap")
      w = Backends::PcapFile.new(path, mode: :write).open
      frames.each { w.send(_1) }
      w.close
      out = File.join(dir, "kept.pcap")
      File.binwrite(out, through_tcpdump(File.binread(path), Capture::FILTER))
      status, lines = lines(out)
      assert_equal 0, status
      got = lines.drop(1).map { _1["packet"] }
      assert_equal frames.first(6).map { _1.unpack1("H*") }, got.map { _1["hex"] }
      assert_equal %w[ARP RARP] * 3, got.map { _1["fields"][1]["name"] }
      assert_equal [[]] * 6, got.map { _1["errors"] }
    end
  end

  # On "any": ARP and RARP whose tag is inside the frame, one or QinQ's
  # two, after the cooked header's protocol. tcpdump keeps what is not IP,
  # here the tagged IPv4, and the helper drops it.
  def test_tcpdump_keeps_tagged_frames_on_any
    arp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode
    rarp = RARP.new_request(sender_mac: A, target_mac: A).encode
    sll = ->(proto, rest) { [4, 1, 6].pack("nnn") + MAC.new(A).encode + "\0\0".b + [proto].pack("n") + rest }
    records = [sll.(0x0806, arp), sll.(0x8035, rarp),
               sll.(0x8100, [100, 0x0806].pack("nn") + arp), sll.(0x8100, [100, 0x8035].pack("nn") + rarp),
               sll.(0x88a8, [10, 0x8100, 200, 0x0806].pack("nnnn") + arp),
               sll.(0x0800, "\x45".b * 28), sll.(0x8100, [100, 0x0800].pack("nn") + ("\x45".b * 28))]
    pcap = [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 113].pack("VvvVVVV") +
           records.map { [1, 0, _1.bytesize, _1.bytesize].pack("VVVV") + _1 }.join
    Dir.mktmpdir do |dir|
      out = File.join(dir, "kept.pcap")
      kept = through_tcpdump(pcap, Capture.filter("any"))
      File.binwrite(out, kept)
      assert_equal 6, Capture::Pcap.new(StringIO.new(kept)).each.count, "tcpdump keeps the tagged IPv4"
      io = StringIO.new
      assert_equal 0, Capture.run(["capture", "-i", "any", "-r", out], out: io)
      lines = io.string.lines.map { JSON.parse(_1) }
      got = lines.drop(1).map { _1["packet"] }
      assert_equal [1, 2, 3, 4, 5], got.map { _1["seq"] }
      assert_equal records.first(5).map { _1.unpack1("H*") }, got.map { _1["hex"] }
      assert_equal [0, 0, 1, 1, 2], got.map { |p| p["fields"].count { _1["name"] == "VLAN" } }
      assert_equal [[]] * 5, got.map { _1["errors"] }
    end
  end

  # tcpdump 4.99 with libpcap 1.10 writes Linux cooked v2 on "any" unless
  # told; the dissector reads v1.
  def test_any_takes_linux_cooked_v1
    argv = Capture.tcpdump(interface: "any", filter: Capture.filter("any"))
    assert_equal ["-y", "LINUX_SLL"], argv[argv.index("-y"), 2]
    assert_equal "any", argv[argv.index("-i") + 1]
    # tcpdump refuses "vlan" on Linux cooked v1.
    assert_equal Capture::FILTER_ANY.split, argv.last(Capture::FILTER_ANY.split.size)
    refute_includes argv, "vlan"
    assert_equal "arp or rarp or not (ip or ip6)", Capture.filter("any")
    refute_includes Capture.tcpdump(interface: "eth1", filter: Capture.filter("eth1")), "-y"
    assert_equal Capture::FILTER, Capture.filter("eth1")
  end

  # On "any", libpcap puts a VLAN tag back after the cooked header's
  # protocol field, as measured on a VLAN subinterface's parent.
  def test_linux_cooked_capture_with_a_vlan_tag
    arp = ARP.new_request(sender_mac: A, sender_ip: "10.99.100.1", target_ip: "10.99.100.2").encode
    sll = [4, 1, 6].pack("nnn") + MAC.new(A).encode + "\0\0".b + [EtherType::VLAN].pack("n") + [100, EtherType::ARP].pack("nn")
    pcap = [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 113].pack("VvvVVVV") + [1, 0, 48, 48].pack("VVVV") + sll + arp
    Dir.mktmpdir do |dir|
      path = File.join(dir, "any.pcap")
      File.binwrite(path, pcap)
      _, out = lines(path)
      got = out[1]["packet"]
      assert_equal ["Linux cooked capture", "VLAN", "ARP"], got["fields"].map { _1["name"] }
      assert_equal [16, 4, "VLAN 100"], got["fields"][1].values_at("offset", "length", "show")
      assert_equal 20, got["fields"][2]["offset"]
      assert_equal "ARP, Request who-has 10.99.100.2 tell 10.99.100.1", got["summary"]
      assert_empty got["errors"]
    end
  end

  def test_an_error_line
    Dir.mktmpdir do |dir|
      path = File.join(dir, "bad.pcap")
      File.binwrite(path, "not a pcap file at all, no")
      status, out = lines(path)
      assert_equal 1, status
      assert_match(/not a pcap stream/, out.first["error"])
      File.binwrite(path, [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 101].pack("VvvVVVV"))
      assert_equal "link type 101 is not supported", lines(path)[1].first["error"]
    end
  end
end
