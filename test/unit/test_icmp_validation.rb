# frozen_string_literal: true

require_relative "../test_helper"
require "datalink/capture"

# ICMP::Validation, its receive policies and its context checks
# (routescope docs/design/icmp.md, "Datalink::ICMP::Validation"), and
# the fault catalog it is held to.
class TestICMPValidation < Minitest::Test
  include Datalink

  DIR = File.expand_path("../fixtures/icmp", __dir__)

  # The kernel's own message from a fixture, with its IP header.
  def captured(name, type)
    Capture::Pcap.new(File.open(File.join(DIR, "#{name}.pcap"), "rb")).each.each do |r|
      d = Capture::IcmpDissect.new(r.data)
      return [d.ip, d.message] if d.message&.type == type
    end
    flunk "no type #{type} in #{name}"
  end

  # Every message the kernel sent passes, given its IP header. A fragment
  # past the first holds no message.
  def test_the_kernels_messages_have_no_finding
    Dir[File.join(DIR, "*.pcap")].each do |f|
      Capture::Pcap.new(File.open(f, "rb")).each.each do |r|
        d = Capture::IcmpDissect.new(r.data)
        next unless d.message

        assert ICMP::Validation.check(d.message, ip: d.ip).ok?, File.basename(f)
      end
    end
  end

  # The design's test: the same captured redirect with and without its
  # first-hop context. The fixture's r1, 10.0.0.1, redirected h1 to r3.
  def test_a_captured_redirect_with_and_without_its_context
    ip, m = captured("redirect", ICMP::REDIRECT)
    without = ICMP::Validation.check(m, ip: ip)
    assert without.ok?
    assert_equal %i[redirect_off_link redirect_not_first_hop], without.unavailable
    with = ICMP::Validation.check(m, ip: ip, first_hop: "10.0.0.1", subnet: "10.0.0.0/24")
    assert with.ok?
    assert_equal [], with.unavailable
    wrong = ICMP::Validation.check(m, ip: ip, first_hop: "10.0.0.2", subnet: "10.0.0.0/24")
    assert_equal [:redirect_not_first_hop], wrong.names

    ip6, m6 = captured("redirect6", ICMP6::REDIRECT)
    assert_equal [:nd_redirect_not_first_hop], ICMP::Validation.check(m6, ip: ip6).unavailable
    assert ICMP::Validation.check(m6, ip: ip6, first_hop: ip6.src).ok?
    assert_equal [:nd_redirect_not_first_hop], ICMP::Validation.check(m6, ip: ip6, first_hop: "fe80::9").names
  end

  # The design's test: the same ICMPv6 message with and without its outer
  # addresses. Without them the checksum is unavailable, not wrong.
  def test_an_icmpv6_checksum_with_and_without_its_addresses
    ip, m = captured("echo6", ICMP6::ECHO_REQUEST)
    without = ICMP::Validation.check(m)
    assert without.ok?
    assert_equal [:checksum], without.unavailable
    assert_equal :unavailable, without.findings.first.verdict
    with = ICMP::Validation.check(m, ip: ip)
    assert_equal [], with.findings
    other = IPv6.new(ip.to_hash.merge(dst: "fd00::99"))
    assert_equal [:checksum], ICMP::Validation.check(m, ip: other).names
  end

  # A first fragment's checksum covers octets in the later fragments, so
  # given an IP header that says more follow it is unavailable, not
  # wrong; without the header the octets alone look wrong.
  def test_a_first_fragments_checksum_is_not_checked
    [["fragments", ICMP::ECHO_REPLY], ["fragments6", ICMP6::ECHO_REPLY]].each do |name, type|
      ip, m = captured(name, type)
      r = ICMP::Validation.check(m, ip: ip)
      assert r.ok?, name
      assert_equal [:checksum], r.unavailable, name
      assert_match(/later fragments/, r.findings.first.detail)
    end
    ip, m = captured("fragments", ICMP::ECHO_REPLY)
    assert_equal [:checksum], ICMP::Validation.check(m).names
    whole = IPv4.new(ip.to_hash.merge(flags: 0))
    assert_equal [:checksum], ICMP::Validation.check(m, ip: whole).names
  end

  # :rfc and :lenient reach the same verdicts; :lenient lists what
  # passed; :strict raises only the rows its RFC leaves to the receiver.
  def test_the_three_policies
    ICMP::Fault.names.each do |name|
      rfc = ICMP::Fault.check(name, policy: :rfc)
      lenient = ICMP::Fault.check(name, policy: :lenient)
      strict = ICMP::Fault.check(name, policy: :strict)
      assert_equal rfc.findings.map(&:to_h), lenient.findings.map(&:to_h), name
      assert_nil rfc.passed
      # A truncated message stops at its first check: nothing else passes.
      refute_empty lenient.passed, name unless name == :truncated
      assert_empty lenient.passed & lenient.names, name
      assert_equal rfc.names, strict.names, name
      strict.findings.each do |f|
        want = f.rule.strict ? :violation : :finding
        assert_equal want, f.verdict, "#{name}: #{f.name}"
      end
    end
    # A MUST discard stays a finding; a SHOULD discard becomes a violation.
    assert_equal :finding, ICMP::Fault.check(:nd_hop_limit, policy: :strict).findings.first.verdict
    assert_equal :violation, ICMP::Fault.check(:redirect_off_link, policy: :strict).findings.first.verdict
    assert_raises(ArgumentError) { ICMP::Validation.check(ICMP::Fault.echo, policy: :loose) }
  end

  # Each crafted message makes exactly its own finding, each control none,
  # and every rule has an entry that makes it.
  def test_each_fault_makes_its_one_finding
    ICMP::Fault.entries.each do |e|
      assert_equal [e.finding].compact, ICMP::Fault.check(e.name).names, e.name
    end
    assert_equal ICMP::Validation::RULES.keys.sort, ICMP::Fault::CATALOG.map { _1[1] }.uniq.sort
  end

  # Each entry's octets decode back to the message that was built.
  def test_each_fault_survives_the_wire
    ICMP::Fault.entries.each do |e|
      packet = e.build.call
      ip, m = ICMP::Fault.decode(packet.encode)
      assert_equal packet.encode, ip.encode, e.name
      assert_equal Codec.octets(packet.payload).unpack1("H*"), m.encode(**(m.is_a?(ICMP6) ? { src: ip.src, dst: ip.dst } : {})).unpack1("H*"), e.name
    end
  end

  def test_a_finding_says_where_it_comes_from
    f = ICMP::Fault.check(:redirect_off_link).findings.first
    assert_equal({ name: :redirect_off_link, verdict: :finding, section: "1122 3.2.2.2", action: :discard,
                   detail: "192.0.2.3, not in 10.0.0.0/24" }, f.to_h)
  end

  # docs/fault-matrix.md is Fault.matrix: a new entry cannot go in
  # without the document written again (rake fault_matrix).
  def test_the_fault_matrix_document_is_current
    doc = File.expand_path("../../docs/fault-matrix.md", __dir__)
    assert_equal ICMP::Fault.matrix, File.read(doc), "run rake fault_matrix"
  end
end
