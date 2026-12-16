# The fault matrix

What the decoder and `Datalink::ICMP::Validation` make of each crafted
message of `Datalink::ICMP::Fault`, against what its RFC asks of a
receiver (routescope `docs/design/icmp.md`, step 3).

**Generated** by `rake fault_matrix` from `lib/datalink/icmp/fault.rb`.
Do not edit it by hand; `test/unit/test_icmp_fault.rb` fails when it
differs from the catalog.

Each entry is an IP packet with one thing wrong, so Validation finds
one finding, the entry's own; the four controls are valid and find
none. **RFC expects** is the receiver action the finding's section
asks: `discard`, `accept`, or `record` where the RFC asks nothing of
a receiver. **:strict** is what the strict policy makes of it: a
violation where the RFC leaves the receiver a choice (a SHOULD, or
nothing said), a finding where it does not. The context checks are
given their context: the receiver's first hop and the subnet the
message arrived on.

The kernel's reaction to each, sent by the live injector to a Linux
node, an FRR router and one of our routers, is a later design
(the owner's answer 4); its columns join this table then.

| Case | What | RFC expects | Validation (`:rfc`) | `:strict` | Decoded |
| --- | --- | --- | --- | --- | --- |
| `valid` | an echo request | accept | none | — | 10.0.0.1 > 10.0.0.10: echo request, id 1, seq 1, length 16 |
| `valid_redirect` | a host redirect from the first hop to a router on the link | accept | none | — | 10.0.0.1 > 10.0.0.10: redirect 10.0.2.1 to host 10.0.0.3, length 36 |
| `valid_extension` | a time exceeded with RFC 5837's interface object | accept | none | — | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 164 |
| `valid_redirect6` | an ND redirect from the first hop | accept | none | — | fe80::1 > fd00::10: redirect, fd00:50::1 to fe80::3, length 40 |
| `truncated` | an echo request cut to 6 octets | record (792) | `truncated` | violation | 10.0.0.1 > 10.0.0.10: [|icmp] |
| `bad_checksum` | an echo request with a checksum one off | record (792; 4443 2.3) | `checksum` | violation | 10.0.0.1 > 10.0.0.10: echo request, id 1, seq 1, length 16 |
| `unknown_type` | type 99, which no RFC defines | discard (1122 3.2.2; 4443 2.4 (b)) | `unknown_type` | finding | 10.0.0.1 > 10.0.0.10: type 99, length 8 |
| `deprecated_mask` | an address mask request, type 17 | record (6918 2) | `deprecated` | violation | 10.0.0.1 > 10.0.0.10: address mask request, length 12 |
| `short_quote` | a port unreachable quoting the header and 4 octets | record (792; 1122 3.2.2) | `short_quote` | violation | 10.0.0.1 > 10.0.0.10: 10.0.2.1 udp port 38 unreachable, length 32 |
| `error_for_error` | a time exceeded quoting a port unreachable | record (1812 4.3.2.7; 1122 3.2.2; 4443 2.4 (e.1), (e.2)) | `error_for_error` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 36 |
| `error_for_fragment` | a time exceeded quoting a fragment at offset 1480 | record (1812 4.3.2.7) | `error_for_fragment` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 43 |
| `error_for_broadcast` | a port unreachable quoting a datagram to 255.255.255.255 | record (1812 4.3.2.7; 4443 2.4 (e.3)) | `error_for_multicast` | violation | 10.0.0.1 > 10.0.0.10: 255.255.255.255 udp port 38 unreachable, length 43 |
| `redirect_network` | a redirect for the network, code 0 | accept (1812 5.2.7.2; 1122 3.2.2.2) | `redirect_network` | finding | 10.0.0.1 > 10.0.0.10: redirect 10.0.2.1 to net 10.0.0.3, length 36 |
| `redirect_off_link` | a redirect to a gateway on another subnet | discard (1122 3.2.2.2) | `redirect_off_link` | violation | 10.0.0.1 > 10.0.0.10: redirect 10.0.2.1 to host 192.0.2.3, length 36 |
| `redirect_not_first_hop` | a redirect from a router not the first hop | discard (1122 3.2.2.2) | `redirect_not_first_hop` | violation | 10.0.0.9 > 10.0.0.10: redirect 10.0.2.1 to host 10.0.0.3, length 36 |
| `extension_past_message` | a time exceeded whose length, 64 words, runs past it | record (4884 4, 9) | `extension_past_message` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 123 |
| `extension_quote_short` | an extension after a 32-octet original datagram | record (4884 4) | `extension_quote_short` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 68 |
| `extension_short` | a length of 32 words followed by 2 octets | record (4884 7) | `extension_short` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 138 |
| `extension_version` | extension version 1 | record (4884 7) | `extension_version` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 164 |
| `extension_checksum` | an extension checksum one off | record (4884 7, 9) | `extension_checksum` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 164 |
| `extension_object_length` | an object of length 2, under its header | record (4884 8, 9) | `extension_object_length` | violation | 10.0.0.1 > 10.0.0.10: time exceeded in-transit, length 168 |
| `v6_bad_checksum` | an ICMPv6 echo request with a checksum one off | record (792; 4443 2.3) | `checksum` | violation | fe80::1 > fd00::10: echo request, id 1, seq 1, length 8 |
| `v6_unknown_informational` | ICMPv6 type 200, informational and undefined | discard (1122 3.2.2; 4443 2.4 (b)) | `unknown_type` | finding | fe80::1 > fd00::10: type 200, length 8 |
| `v6_unknown_error` | ICMPv6 type 5, an undefined error | accept (4443 2.4 (a)) | `unknown_error` | finding | fe80::1 > fd00::10: type 5, length 63 |
| `v6_no_upper_layer` | a port unreachable quoting a Hop-by-Hop header cut short | discard (4443 2.4 (d)) | `no_upper_layer` | finding | fe80::1 > fd00::10: destination unreachable, unreachable port, fd00:50::1, length 50 |
| `v6_error_for_multicast` | a port unreachable quoting a datagram to ff02::1 | record (1812 4.3.2.7; 4443 2.4 (e.3)) | `error_for_multicast` | violation | fe80::1 > fd00::10: destination unreachable, unreachable port, ff02::1 udp port 38, length 63 |
| `v6_error_for_redirect` | a time exceeded quoting a redirect | record (1812 4.3.2.7; 1122 3.2.2; 4443 2.4 (e.1), (e.2)) | `error_for_error` | violation | fe80::1 > fd00::10: time exceeded in-transit for fd00:50::1, length 88 |
| `nd_bad_checksum` | a neighbor advertisement with a checksum one off | discard (4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1) | `nd_checksum` | finding | fe80::1 > fd00::10: neighbor advertisement, tgt is fe80::1, length 24 |
| `nd_hop_limit` | a neighbor advertisement with hop limit 64 | discard (4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1) | `nd_hop_limit` | finding | fe80::1 > fd00::10: neighbor advertisement, tgt is fe80::1, length 24 |
| `nd_code` | a neighbor solicitation with code 1 | discard (4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1) | `nd_code` | finding | fe80::1 > fd00::10: neighbor solicitation, who has fd00::10, length 24 |
| `nd_short` | a neighbor solicitation of 16 octets | discard (4861 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1) | `nd_short` | finding | fe80::1 > fd00::10: neighbor solicitation [|icmp6] |
| `nd_option_length` | a neighbor solicitation with an option of length 0 | discard (4861 4.6, 6.1.1, 6.1.2, 7.1.1, 7.1.2, 8.1) | `nd_option_length` | finding | fe80::1 > fd00::10: neighbor solicitation, who has fd00::10, length 32 |
| `nd_target_multicast` | a neighbor solicitation for ff02::1 | discard (4861 7.1.1, 7.1.2) | `nd_target_multicast` | finding | fe80::1 > fd00::10: neighbor solicitation, who has ff02::1, length 24 |
| `nd_source_global` | a redirect from a global address | discard (4861 6.1.2, 8.1) | `nd_source` | finding | fd00::1 > fd00::10: redirect, fd00:50::1 to fe80::3, length 40 |
| `nd_redirect_multicast` | a redirect for ff02::1 | discard (4861 8.1) | `nd_redirect_destination` | finding | fe80::1 > fd00::10: redirect, ff02::1 to fe80::3, length 40 |
| `nd_redirect_target` | a redirect to a global target, not the destination | discard (4861 8.1) | `nd_redirect_target` | finding | fe80::1 > fd00::10: redirect, fd00:50::1 to fd00::3, length 40 |
| `nd_redirect_not_first_hop` | a redirect from a router not the first hop | discard (4861 8.1) | `nd_redirect_not_first_hop` | finding | fe80::9 > fd00::10: redirect, fd00:50::1 to fe80::3, length 40 |
