# ICMP: the codec and its capture

Status: approved in routescope, `docs/design/icmp.md`, release 1
(2026-12-09), with amendment 3 (2026-12-16): labelled frames. That
document is the whole design, with its reviews and the owner's answers.
This note is what datalink-socket builds of it, and what was measured
here while building it.

## What is built here

datalink-socket's part of release 1, steps 1 to 4 of that document's
"Work", in one pull request, one commit each:

1. This note.
2. The codec: `Datalink::IPv4` and `IPv6`, the thin headers an ICMP
   error quotes; `Datalink::MPLS`, a label stack entry (RFC 3032 section
   2.1); `Datalink::ICMP` and `ICMP6`, with the RFC 4884 extension
   structure and its objects (RFC 4950, 5837, 8335). Each is built four
   ways and round-trips byte for byte, a wrong checksum included.
3. `Datalink::ICMP::Validation`, the findings with their receive
   policies, and `docs/fault-matrix.md`, held by a test.
4. `datalink-capture --protocol icmp`: the filter and the dissector,
   with the label stack read above IP (amendment 3).

The injector, `Attack::Icmp`, is a separate design (the owner's
answer 4).

## The wire gate, and how its fixtures are made

`script/icmp-fixtures.sh` (root, tcpdump, tshark) builds network
namespaces, has the kernel send each message release 1 reads, and
writes one pcap per case to `test/fixtures/icmp/`, with tshark's JSON
reading of it. The unit suite reads the files, with no privilege: our
fields against tshark's, field for field, and every message re-encoded
to the octets captured. `l3vpn-pe1-eth1.pcap` is the labelled ping of
amendment 3, recorded on routescope's l3vpn-lab.

Recorded 2026-12-16 on ospflab, kernel 7.0.0, tcpdump 4.99, tshark
4.6.4. `fragments` and `fragments6` the same day, with tcpdump 4.99.6
and libpcap 1.10.6; the script records only the cases it is given, when
given any, and has tshark read each fragment alone, as the helper does.

## Measured while building

- **Linux sends an ND Redirect only to a link-local gateway.** r1's
  route `fd00:50::/64 via fd00::3`, the better router's global address,
  drew no Redirect; via r3's link-local address it drew one. RFC 4861
  section 8.2 says a Redirect's Target Address is the better router's
  link-local address, so the kernel keeps to it rather than sending a
  wrong one. The fixture script routes through the link-local address.
- **A label TTL that runs out in a P router draws no ICMP.** On
  l3vpn-lab, `ping -t 2` from ce1a to ce2a left pe1 with labels at TTL
  1; p1 dropped it and nothing came back. Linux's MPLS forwarding sends
  no Time Exceeded, so no lab of ours makes an RFC 4950 object, and the
  label stack object is tested on our own encoding, as release 1's
  "Extensions with no peer" row says.
- **The kernel's extensions are RFC 5837's interface object**, C-Type
  15 (role 0, with ifIndex, address, name and MTU), on Time Exceeded and
  Port Unreachable in both families, once
  `icmp_errors_extension_mask` is 1. The quote is padded to 128 octets
  and the length attribute set, as RFC 4884 section 4 asks.
- **Fragments, read alone.** A ping of 1472 octets without DF across
  r1's MTU-1400 hop came back from r2 in two fragments: 1396 octets
  with MF, then 124 at offset 1376. tcpdump -n prints the second as
  `IP 10.0.2.1 > 10.0.0.10: ip-proto-1`, and an IPv6 fragment as
  `frag (1448|160)`, the first as `frag (0|1448) ICMP6, ...`. tshark,
  with defragmenting off, leaves a first fragment's checksum unverified
  (status 2): it covers octets in the later fragments. So does the
  helper, and `ICMP::Validation` answers it unavailable.
- **libpcap's `icmp6` matches a fragment.** It reads a Fragment header
  whose next header is 58 as ICMPv6, and `icmp` reads the protocol of
  every IPv4 fragment: the default filters kept all seven frames of
  the two cases. On `any` the helper's own post-filter dropped every
  fragment past the first, as it held no message; routescope's
  path-mtu lab showed it on r1 (2026-12-16).
