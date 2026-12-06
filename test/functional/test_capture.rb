# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture"
require "datalink/backends/pcap_file"
require "stringio"
require "tmpdir"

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
      assert_equal({ "interface" => nil, "file" => path, "link" => "ethernet", "filter" => "arp or rarp",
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
