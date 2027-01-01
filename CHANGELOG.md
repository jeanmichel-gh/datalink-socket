# Changelog

## Unreleased

### Changed
- The license is BSD 2-Clause alone. It was Ruby's terms, which offered
  BSD 2-Clause or Ruby's own conditions.

### Added
- `Datalink::ICMP` and `ICMP6`: RFC 792 and RFC 4443, with RFC 4884's
  extension structure, RFC 4950's label stack, RFC 5837's interface
  information, RFC 8335's Extended Echo and RFC 6918's deprecated types.
  Built four ways, round-tripped byte for byte, `to_s` in tcpdump's
  words and `to_capture` in routescope's fields. `IPv4`, `IPv6` and
  `MPLS`: the thin headers an error quotes and a labelled frame carries.
- `Datalink::ICMP::Validation`: what a message violates, each finding
  with its RFC section and the receiver action it asks; context checks
  (the outer header, the first hop, the subnet) answer unavailable
  without their context; the `:rfc`, `:lenient` and `:strict` receive
  policies. `Datalink::ICMP::Fault`: 33 crafted messages, one finding
  each, and `docs/fault-matrix.md` from them (`rake fault_matrix`).
- `datalink-capture --protocol icmp`: ICMP and ICMPv6, unlabelled or
  under one or two MPLS labels, over Ethernet or Linux cooked capture.
  Bare stays ARP (routescope `docs/design/icmp.md`).
- `ARP#to_capture` and `RARP#to_capture`: a packet's fields for a packet
  capture, each with its offset in the frame, its length, its value and
  its text, in the shape routescope's packet pane reads.
  `Datalink::Capture.address_resolution` reads them from octets as they
  came, so a packet with other lengths, an opcode not of its EtherType,
  or cut short is shown with an error rather than refused.
- `datalink-capture`: ARP and RARP from tcpdump, untagged or under one
  or two VLAN tags, dissected, one JSON line per packet, over Ethernet
  (VLAN tags) or Linux cooked capture v1, which it asks for on `any`. Its
  image is the Dockerfile's `capture` target.
- `Datalink::Capture.ethernet(octets, offset)`: an Ethernet frame's
  fields wherever it sits, as the frame inside a VXLAN, MPLS or SRv6
  packet: the header with its VLAN tags, then ARP or RARP and its
  padding, or the payload as one field for the caller. Its summary is
  tcpdump -e's words. datalink-capture reads Ethernet with it, and
  prints the same lines as before (routescope `docs/design/vtep-capture.md`).

### Fixed
- `datalink-capture --protocol icmp` and IP fragments. A fragment past
  the first was shown as `not ICMP` with an error; it is a valid
  fragment, now shown with tcpdump's words (`ip-proto-1`, IPv6's
  `frag (1448|160)`), its octets as a `fragment` field, and no error. On
  `any` the helper dropped it; it is kept now, labelled or not. A first
  fragment's checksum, which covers octets in the later fragments, is
  not checked, as tshark leaves it unverified, and
  `ICMP::Validation` answers it unavailable given an IP header that
  says more fragments follow. An IPv6 first fragment's summary starts
  `frag (0|1448)`, as tcpdump's does. `IPv6#fragment` reads the
  Fragment header.

## 1.1.0 (2026-11-30)

### Added
- `CapturedFrame#packet_type` and `#outgoing?`. The Linux backend fills
  it from the kernel's sockaddr_ll: `:host`, `:broadcast`, `:multicast`,
  `:otherhost` or `:outgoing`. Other backends leave it nil.
  `CapturedFrame.new(bytes, timestamp)` still works.
- The Linux backend's `ignore_outgoing: true` option. It drops the
  frames this host sends out of the interface, through another socket or
  its own IP stack, with `PACKET_IGNORE_OUTGOING` (Linux 4.20 and
  later). On an older kernel, `recv` drops them itself. Without it, a
  program that forwards frames forwards the host's own traffic.

### Fixed
- The Linux backend's `recv` with a timeout of 0 now reads a frame that
  is already waiting. It used to raise `TimeoutError` without looking,
  because it selected only while time was left.

## 1.0.0 (2026-10-25)

A full rewrite of the 2011 library into a modern, tested layer-2 toolkit.

### Added
- `Datalink::MAC`: immutable MAC value object with parsing, equality,
  hashing, broadcast/multicast/local tests, and `MAC.random`.
- `Datalink::Frame`: Ethernet II frame with encode/parse, 802.1Q VLAN
  tag support, and padding. Plus `Frame.ieee_802_3` to build a
  length-encapsulated frame, and `Frame#sdu` to read the payload trimmed
  to that length (dropping any NIC padding).
- `Datalink::LLC`: IEEE 802.2 LLC header (U-format), for protocols that
  run over 802.2 such as IS-IS, STP, and CDP.
- `Datalink::Socket`: one facade over pluggable backends.
- Backends: `linux` (AF_PACKET), `bpf` (macOS/BSD), plus `loopback` and
  `pcap_file` for privilege-free testing and offline work.
- `Datalink::ARP` and `Datalink::ARP::Resolver`.
- `Datalink::RARP`.
- `Datalink::Spoof`, `Datalink::Masquerade`, and
  `Datalink::Attack::ArpPoison` (bidirectional MITM with forwarding and
  cache restore).
- Example CLIs: `arp-scan`, `arp-spoof`.
- Minitest unit and functional suites (69 tests), CI for Ruby 3.1-3.4.

### Changed from the 2011 version
- No more core-class monkey-patching (`ruby-ext.rb` is gone).
- Platform is detected from `RUBY_PLATFORM`, not by shelling out to
  `uname` at require time.
- Backends share one interface instead of two divergent `recv` shapes.
- The Linux backend composes a `::Socket` rather than subclassing it,
  avoiding a constant-name collision with `Datalink::Socket`.
- ARP no longer builds its own Ethernet header; the Frame layer does.

### Compatibility
- The ARP request wire format is byte-identical to the 2011 library, so
  captures and tests against the old version still match.
