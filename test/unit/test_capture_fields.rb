# frozen_string_literal: true

require_relative "../test_helper"

# to_capture on ARP and RARP: every field's offset and length against
# encode's octets (routescope docs/design/arp-capture.md).
class TestCaptureFields < Minitest::Test
  include Datalink

  A = "aa:bb:cc:dd:ee:01"
  B = "aa:bb:cc:dd:ee:02"

  def leaves(field) = field[:children] ? field[:children].flat_map { leaves(_1) } : [field]

  # Each leaf's value is the octets at its offset, and the leaves cover
  # the packet once, in order.
  def assert_covers(packet, field, offset)
    octets = packet.encode
    at = offset
    leaves(field).each do |f|
      assert_equal at, f[:offset], f[:name]
      wire = octets.byteslice(f[:offset] - offset, f[:length])
      expect = f[:value].is_a?(Integer) ? wire.unpack1(f[:length] == 1 ? "C" : "n") : wire.unpack1("H*")
      assert_equal expect, f[:value], f[:name]
      at += f[:length]
    end
    assert_equal offset + octets.bytesize, at
    assert_equal octets.bytesize, field[:length]
  end

  def test_arp_request_fields
    arp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2")
    f = arp.to_capture(14)
    assert_equal "ARP", f[:name]
    assert_equal 14, f[:offset]
    assert_covers arp, f, 14
    names = f[:children].map { _1[:name] }
    assert_equal ["hardware type", "protocol type", "hardware address length", "protocol address length", "opcode",
                  "sender hardware address", "sender protocol address", "target hardware address",
                  "target protocol address"], names
    shows = f[:children].to_h { [_1[:name], _1[:show]] }
    assert_equal "1 Ethernet", shows["hardware type"]
    assert_equal "0x0800 IPv4", shows["protocol type"]
    assert_equal "1 Request", shows["opcode"]
    assert_equal A, shows["sender hardware address"]
    assert_equal "10.0.12.2", shows["target protocol address"]
    assert_equal "Request who-has 10.0.12.2 tell 10.0.12.1", f[:show]
  end

  def test_each_opcode_summary_in_tcpdumps_words
    reply = ARP.new_reply(sender_mac: B, sender_ip: "10.0.12.2", target_mac: A, target_ip: "10.0.12.1")
    assert_equal "Reply 10.0.12.2 is-at #{B}", reply.to_capture[:show]
    assert_covers reply, reply.to_capture, 0
    rreq = RARP.new_request(sender_mac: A, target_mac: A)
    assert_equal "RARP", rreq.to_capture[:name]
    assert_equal "Reverse Request who-is #{A} tell #{A}", rreq.to_capture[:show]
    assert_covers rreq, rreq.to_capture(18), 18
    rrep = RARP.new_reply(sender_mac: B, sender_ip: "10.0.12.2", target_mac: A, target_ip: "10.0.12.9")
    assert_equal "Reverse Reply #{A} at 10.0.12.9", rrep.to_capture[:show]
    assert_equal "4 Reverse Reply", rrep.to_capture[:children][4][:show]
  end

  def test_gratuitous_marked
    arp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.1")
    r = Capture.address_resolution(arp.encode, 14, EtherType::ARP)
    assert_equal "ARP, Request who-has 10.0.12.1 tell 10.0.12.1 (gratuitous)", r[:summary]
    assert_empty r[:errors]
  end

  # RFC 903: under RARP's EtherType, 1 and 2 keep ARP's meaning; RFC 826
  # defines no 3 or 4 for ARP.
  def test_opcode_not_of_its_ethertype
    rarp_as_arp = RARP.new_request(sender_mac: A, target_mac: A).encode
    r = Capture.address_resolution(rarp_as_arp, 0, EtherType::ARP)
    assert_equal ["ARP: opcode 3 is not defined for ARP"], r[:errors]
    arp_as_rarp = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode
    assert_empty Capture.address_resolution(arp_as_rarp, 0, EtherType::RARP)[:errors]
    r = Capture.address_resolution([1, 0x0800, 6, 4, 9].pack("nnCCn") + ("\0" * 20), 0, EtherType::RARP)
    assert_equal ["RARP: opcode 9 is not defined for RARP"], r[:errors]
    assert_equal "RARP, opcode 9", r[:summary]
  end

  # A packet is shown as it came: other lengths read as octets, an error said.
  def test_other_lengths_shown_as_octets
    octets = [6, 0x86dd, 8, 16, 1].pack("nnCCn") + ("\x11" * 8) + ("\x22" * 16) + ("\x33" * 8) + ("\x44" * 16)
    r = Capture.address_resolution(octets, 14, EtherType::ARP)
    assert_equal 56, r[:field][:length]
    kids = r[:field][:children]
    assert_equal "0x86dd IPv6", kids[1][:show]
    assert_equal ["11" * 8, 22], [kids[5][:show], kids[5][:offset]]
    assert_equal ["44" * 16, 54, 16], [kids[8][:show], kids[8][:offset], kids[8][:length]]
    assert_equal 1, r[:errors].size
    assert_match(/hardware type 6, protocol type 0x86dd, lengths 8 and 16/, r[:errors].first)
  end

  def test_cut_short
    octets = ARP.new_request(sender_mac: A, sender_ip: "10.0.12.1", target_ip: "10.0.12.2").encode.byteslice(0, 16)
    r = Capture.address_resolution(octets, 14, EtherType::ARP)
    assert_equal ["ARP: 16 octets, its addresses need 28"], r[:errors]
    names = r[:field][:children].map { _1[:name] }
    assert_equal "sender hardware address", names[5]
    assert_equal ["truncated", 28, 2], r[:field][:children].last.values_at(:name, :offset, :length)
    assert_equal 16, r[:field][:length]
    assert_equal "ARP, Request, truncated", r[:summary]

    r = Capture.address_resolution("\x00\x01\x08", 14, EtherType::RARP)
    assert_equal ["RARP: 3 octets, shorter than its 8-octet header"], r[:errors]
    assert_equal "truncated", r[:field][:name]
  end
end
