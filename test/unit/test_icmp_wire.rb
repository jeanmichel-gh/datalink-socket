# frozen_string_literal: true

require_relative "../test_helper"
require "json"
require "datalink/capture"

# The wire gate (routescope docs/design/icmp.md, "Tests"): the ICMP the
# Linux kernel sent, recorded by script/icmp-fixtures.sh in network
# namespaces, with tshark's and tcpdump's reading of each packet beside
# it. Every message decodes as tshark decodes it, its summary is
# tcpdump's line, and it encodes back to the octets captured. The
# labelled ping is amendment 3's, recorded on routescope's l3vpn-lab.
# A fragment past the first has no message: its IP header's fragment
# fields are checked against tshark's, which reads each fragment alone.
# No privilege: the files are read.
class TestICMPWire < Minitest::Test
  include Datalink

  DIR = File.expand_path("../fixtures/icmp", __dir__)
  CASES = Dir[File.join(DIR, "*.pcap")].map { File.basename(_1, ".pcap") }.sort

  def frames(name)
    Capture::Pcap.new(File.open(File.join(DIR, "#{name}.pcap"), "rb")).each.map(&:data)
  end

  def tshark(name) = JSON.parse(File.read(File.join(DIR, "#{name}.tshark.json"))).map { _1["_source"]["layers"] }

  def tcpdump(name) = File.readlines(File.join(DIR, "#{name}.tcpdump.txt"), chomp: true)

  def int(v) = v.is_a?(Array) ? v.map { int(_1) } : Integer(v)

  # The one value of +key+ in +h+, not looking inside +skip+'s nested layers.
  def one(h, key, skip: %w[ip ipv6 udp tcp icmp icmpv6])
    return h[key] if h.key?(key)

    h.each do |k, v|
      next if skip.include?(k)

      (v.is_a?(Array) ? v : [v]).each do |x|
        next unless x.is_a?(Hash)

        r = one(x, key, skip: skip)
        return r unless r.nil?
      end
    end
    nil
  end

  def test_every_case_is_recorded
    assert_operator CASES.size, :>=, 20
    CASES.each { |c| assert_equal frames(c).size, tshark(c).size, c }
  end

  def test_the_summary_is_tcpdumps_line
    CASES.each do |c|
      frames(c).zip(tcpdump(c)).each do |f, line|
        assert_equal line, Capture::IcmpDissect.new(f).to_h[:summary], c
      end
    end
  end

  # Messages cut inside their header, or an ND message inside its fixed
  # part, built here (the kernel sends none): tcpdump's line for each.
  def test_cut_messages_as_tcpdump_prints_them
    %w[cut cut6].each do |c|
      path = File.join(DIR, "cut", c)
      frames = Capture::Pcap.new(File.open("#{path}.pcap", "rb")).each.map(&:data)
      lines = File.readlines("#{path}.tcpdump.txt", chomp: true)
      assert_equal lines.size, frames.size
      frames.zip(lines).each { |f, line| assert_equal line, Capture::IcmpDissect.new(f).to_h[:summary], c }
    end
  end

  # routescope's packet pane gives each octet to the field that holds it,
  # a field with children through its children (its decoder.ts owners):
  # every octet of every frame is in a leaf.
  def test_every_octet_is_in_a_leaf
    leaves = lambda do |fields|
      fields.flat_map { |f| (f[:children] || []).empty? ? [f] : leaves.call(f[:children]) }
    end
    (CASES.map { File.join(DIR, "#{_1}.pcap") } + Dir[File.join(DIR, "cut", "*.pcap")]).each do |path|
      Capture::Pcap.new(File.open(path, "rb")).each.each do |r|
        h = Capture::IcmpDissect.new(r.data).to_h
        held = Array.new(h[:length], false)
        leaves.call(h[:fields]).each { |f| f[:length].times { held[f[:offset] + _1] = true } }
        assert_equal [], held.each_index.reject { held[_1] }, "#{File.basename(path)}: #{h[:summary]}"
      end
    end
  end

  def test_every_message_round_trips_with_no_error
    CASES.each do |c|
      frames(c).each do |f|
        d = Capture::IcmpDissect.new(f)
        assert d.icmp?, c
        assert_equal [], d.to_h[:errors], c
        m = d.message
        if m.nil?
          assert_operator d.fragment[:offset], :>, 0, c
          next
        end
        hex = f.unpack1("H*")
        assert_includes hex, m.encode.unpack1("H*"), c
      end
    end
  end

  def test_each_field_as_tshark_reads_it
    checked = Hash.new(0)
    CASES.each do |c|
      frames(c).zip(tshark(c)).each do |f, layers|
        d = Capture::IcmpDissect.new(f)
        fragment(c, d, layers, checked)
        m = d.message or next
        v6 = layers.key?("icmpv6")
        t = layers[v6 ? "icmpv6" : "icmp"]
        pre = v6 ? "icmpv6" : "icmp"
        ours = { "#{pre}.type" => m.type, "#{pre}.code" => m.code, "#{pre}.checksum" => m.checksum }
        # tshark's status: 0 wrong, 1 correct, 2 not verified, as on a first fragment.
        show = d.to_h[:fields].find { _1[:name] == m.class::NAME }[:children][2][:show]
        status = { "(correct)" => 1, "(wrong" => 0, "(not checked" => 2 }.find { show.include?(_1[0]) }
        ours["#{pre}.checksum.status"] = status&.last
        ours.compact!
        if v6
          ours.merge!("icmpv6.echo.identifier" => m[:id], "icmpv6.echo.sequence_number" => m[:seq]) if [128, 129].include?(m.type)
          ours["icmpv6.mtu"] = m[:mtu] if m.type == 2
          ours["icmpv6.length"] = m[:length] if [1, 3].include?(m.type) && m[:length].positive?
          ours["icmpv6.nd.ns.target_address"] = m[:target] if m.type == 135
          ours["icmpv6.nd.na.target_address"] = m[:target] if m.type == 136
          if m.type == 136
            ours.merge!("icmpv6.nd.na.flag.r" => m[:router] ? 1 : 0, "icmpv6.nd.na.flag.s" => m[:solicited] ? 1 : 0,
                        "icmpv6.nd.na.flag.o" => m[:override] ? 1 : 0)
          end
          ours.merge!("icmpv6.nd.rd.target_address" => m[:target], "icmpv6.rd.na.destination_address" => m[:destination]) if m.type == 137
        else
          ours.merge!("icmp.ident" => m[:id], "icmp.seq" => m[:seq]) if [0, 8].include?(m.type)
          ours["icmp.mtu"] = m[:mtu] if m.type == 3 && m.code == 4
          ours["icmp.redir_gw"] = m[:gateway] if m.type == 5
          ours["icmp.length"] = m[:length] if m[:length]&.positive?
        end
        if m[:length]&.positive?
          ours["#{pre}.length.original_datagram"] = m[:original].bytesize unless v6
        end
        ours.each do |key, want|
          got = one(t, key)
          next if got.nil? && key.end_with?("original_datagram")

          refute_nil got, "#{c}: tshark has no #{key}"
          got = int(got) if want.is_a?(Integer)
          assert_equal want, got, "#{c}: #{key}"
          checked[key] += 1
        end
        quote(c, m, t, v6, checked)
        extension(c, m, t, checked)
        labels(c, d, layers, checked)
      end
    end
    %w[icmp.type icmpv6.type icmp.mtu icmpv6.mtu icmp.redir_gw icmp.length icmpv6.length icmp.ext.checksum
       icmp.int_info.name mpls.label ip.dst ipv6.dst udp.dstport icmpv6.nd.rd.target_address
       ip.frag_offset ipv6.fraghdr.offset].each do |k|
      assert_operator checked[k], :>, 0, "no case checked #{k}"
    end
  end

  private

  def context(frame)
    d = Capture::IcmpDissect.new(frame)
    ip6 = d.to_h[:fields].find { _1[:name] == "IPv6" }
    return {} unless ip6

    kids = ip6[:children]
    { src: kids.find { _1[:name] == "source" }[:value], dst: kids.find { _1[:name] == "destination" }[:value] }
  end

  # The frame's own fragment fields, as tshark reads them: none when
  # whole, the offset in 8-octet units, more fragments, the identification.
  def fragment(c, d, layers, checked)
    fr = d.fragment
    if (v4 = layers["ip"]) && !layers.key?("ipv6")
      want = [Integer(v4["ip.frag_offset"]), v4["ip.flags_tree"]["ip.flags.mf"] == "1", Integer(v4["ip.id"])]
      if want[0].zero? && !want[1]
        assert_nil fr, "#{c}: not a fragment"
        return
      end
      assert_equal want, [fr[:offset] / 8, fr[:more], fr[:id]], "#{c}: fragment"
      checked["ip.frag_offset"] += 1
    else
      h = layers["ipv6"]["ipv6.fraghdr"]
      return assert_nil(fr, "#{c}: not a fragment") unless h

      want = [Integer(h["ipv6.fraghdr.offset"]), h["ipv6.fraghdr.more"] == "1", Integer(h["ipv6.fraghdr.ident"])]
      assert_equal want, [fr[:offset] / 8, fr[:more], fr[:id]], "#{c}: fragment"
      checked["ipv6.fraghdr.offset"] += 1
    end
  end

  # The quoted datagram, as tshark reads it inside the error.
  def quote(c, m, t, v6, checked)
    q = m.quote or return
    ipk = v6 ? "ipv6" : "ip"
    inner = t[ipk] or return
    { "#{ipk}.src" => q[:ip].src, "#{ipk}.dst" => q[:ip].dst }.each do |k, want|
      assert_equal want, inner[k], "#{c}: quoted #{k}"
      checked[k] += 1
    end
    tr = q[:transport] or return
    if (u = t["udp"])
      assert_equal [tr[:src_port], tr[:dst_port]], [int(u["udp.srcport"]), int(u["udp.dstport"])], "#{c}: quoted ports"
      checked["udp.dstport"] += 1
    end
    inner_icmp = t[v6 ? "icmpv6" : "icmp"]
    return unless inner_icmp.is_a?(Hash) && tr[:type]

    assert_equal tr[:type], int(inner_icmp["#{v6 ? 'icmpv6' : 'icmp'}.type"]), "#{c}: quoted type"
    checked["quoted type"] += 1
  end

  # RFC 4884 and RFC 5837, as tshark reads them.
  def extension(c, m, t, checked)
    e = m[:extension] or return
    x = t["icmp.ext"]
    refute_nil x, "#{c}: tshark sees no extension"
    assert_equal e.version, int(x["icmp.ext.version"])
    assert_equal e.checksum, int(x["icmp.ext.checksum"])
    assert_equal "1", x["icmp.ext.checksum.status"]
    checked["icmp.ext.checksum"] += 1
    o = x["Interface Information Object"]
    i = e.objects.first.interface
    assert_equal [e.objects.first.length, i[:ifindex], i[:mtu]],
                 [int(o["icmp.ext.length"]), int(o["icmp.int_info.index"]), int(o["icmp.int_info.mtu"])], c
    a = o["IP Address Sub-Object"]
    assert_equal i[:address], a["icmp.int_info.ipv4"] || a["icmp.int_info.ipv6"], c
    assert_equal i[:name], o["Interface Name Sub-Object"]["icmp.int_info.name"], c
    checked["icmp.int_info.name"] += 1
  end

  # Amendment 3: the label stack, entry by entry, as tshark reads it.
  def labels(c, d, layers, checked)
    t = layers["mpls"] or return
    ours = d.to_h[:fields].find { _1[:name] == "MPLS" }[:children]
    theirs = t.is_a?(Array) ? t : [t]
    assert_equal theirs.size, ours.size, c
    theirs.zip(ours).each do |th, f|
      kids = f[:children].to_h { [_1[:name], _1[:value]] }
      assert_equal [int(th["mpls.label"]), int(th["mpls.exp"]), int(th["mpls.bottom"]), int(th["mpls.ttl"])],
                   [kids["label"], kids["traffic class"], kids["bottom of stack"], kids["time to live"]], c
      checked["mpls.label"] += 1
    end
  end
end
