# CLAUDE.md

Guide for AI agents working on datalink-socket. Read this before changing anything.

## What this is

datalink-socket is a pure-Ruby layer-2 toolkit. It captures and injects
whole Ethernet frames, builds and parses ARP and RARP, and reads and
writes `.pcap` files. It also carries the IEEE 802.3 and LLC framing that
IS-IS and other link-layer protocols sit on.

It is the raw link-layer library the rest of the routing-protocol platform
builds on. isis4r speaks IS-IS over it.

## The one rule the rest follow from

**The packet and framing code is pure Ruby and needs no privileges. Only
the live backends touch a raw socket.** `MAC`, `Frame`, `LLC`, `EtherType`,
ARP and RARP are value objects and codecs: they build, encode and parse in
memory, and a test exercises them with no root and no NIC. A raw `AF_PACKET`
or `BPF` socket is reached only through `Backends::Linux` and `Backends::BPF`.

So the whole stack runs in a test over the `loopback` and `pcap_file`
backends, and that is how the suite and isis4r both use it. Keep that line:
never reach for a socket, an interface name or a capability outside a live
backend.

A length the codec works out must fit its field, or it raises, as in
ldp4r: `Frame.ieee_802_3` refuses a payload past 65,535 octets. An
explicit value, such as `ether_type:` on `Frame.new`, is sent as given.

## Layout

datalink-socket is published as a gem, so the library lives under `lib/`,
and everything under it is namespaced under `datalink/`.

```
datalink-socket.gemspec    the gem: name datalink-socket, require_paths ["lib"]
lib/datalink.rb            entry point, requires everything
lib/datalink/version.rb    Datalink::VERSION, read by the gemspec
lib/datalink/mac.rb        MAC address value object, immutable, compares by value
lib/datalink/frame.rb      Ethernet II and IEEE 802.3 frames: encode, parse, VLAN
lib/datalink/ether_type.rb EtherType constants and names
lib/datalink/llc.rb        IEEE 802.2 LLC header (U-format): wrap and parse
lib/datalink/socket.rb     Datalink::Socket, the facade that picks a backend
lib/datalink/backends/     base, linux (AF_PACKET), bpf, loopback, pcap_file
lib/datalink/arp.rb        ARP packets, request/reply
lib/datalink/arp/resolver.rb  IP-to-MAC resolution over a live socket
lib/datalink/rarp.rb       Reverse ARP
lib/datalink/codec.rb      the Codec mixin: built four ways, to_shex, the Internet checksum
lib/datalink/ipv4.rb, ipv6.rb  the thin IP headers an ICMP error quotes; IPv6's extension chain
lib/datalink/mpls.rb       an MPLS label stack entry, and a stack read to its bottom
lib/datalink/icmp.rb, icmp6.rb, icmp/  ICMP and ICMPv6 (docs/design/icmp.md): icmp/message.rb
                           the shared reader, icmp/extension.rb RFC 4884's structure and objects,
                           icmp/validation.rb the findings and receive policies, icmp/fault.rb
                           the crafted messages and docs/fault-matrix.md (rake fault_matrix)
lib/datalink/capture.rb    datalink-capture: ARP and RARP, or with --protocol icmp ICMP and
                           ICMPv6, from tcpdump, as JSON lines; capture/fields.rb, to_capture's
                           fields; capture/ethernet.rb, a frame's fields wherever it sits (vtep4r
                           reads the inner frame with it); capture/icmp.rb, the ICMP frame, its
                           label stack (Capture.mpls) and IP
lib/datalink/spoof.rb      ARP spoofing primitives
lib/datalink/masquerade.rb change and restore an interface MAC
lib/datalink/attack/arp_poison.rb  bidirectional MITM
lib/datalink/error.rb      the error classes
exe/                       command-line tools shipped with the gem
test/unit/                 one test file per codec, no privileges
test/functional/           the stack over loopback and pcap_file, no privileges
test/fixtures/icmp/        the kernel's ICMP, recorded by script/icmp-fixtures.sh (root), with
                           tshark's and tcpdump's reading: the wire gate's input
test/live/                 the live socket smoke test, needs root
```

A `Datalink::Socket` is a thin front door: it chooses a backend (the host
default, or one named with `backend:`) and forwards `recv`, `send` and
`each_frame` to it. The codecs know nothing about sockets.

## Platforms and privileges

| OS       | Backend   | Needs                                  |
|----------|-----------|----------------------------------------|
| Linux    | AF_PACKET | root or `CAP_NET_RAW`                  |
| macOS    | BPF       | root, or access to `/dev/bpf*`         |
| FreeBSD  | BPF       | same as macOS                          |
| any      | loopback  | nothing; in-memory, for tests          |
| any      | pcap_file | nothing; read/write `.pcap` offline    |

A raw layer-2 socket is a privileged operation. On Linux grant it without
root through the capability: `sudo setcap cap_net_raw+ep $(which ruby)`, or
run the process as root. Windows is not supported out of the box. Requires
Ruby 3.1 or newer.

## Testing

The full unit suite needs no privileges and runs anywhere:

```sh
bundle exec rake test:unit
```

`bundle exec rake test` also runs the functional suite, which drives the
whole stack over the `loopback` and `pcap_file` backends and still needs no
privileges. Both must pass before a PR.

Only the live socket smoke test needs root, and it is not part of either
suite above:

```sh
sudo ruby -Ilib test/live/smoke_linux.rb
```

So there is no part of the gated suite that privileges unlock. If a change
cannot be proved without a raw socket, it belongs behind a backend and its
logic belongs in a codec a unit test can reach.

Tests assert on the encoded bytes. A frame or packet is its wire form, so
compare `to_shex` (hex of the wire bytes) against hex worked out from the
layout, not two objects for equality.

## The contract with isis4r

isis4r depends on this gem (`datalink-socket ~> 1.0`) and its Docker image
builds with datalink-socket as a named build context
(`--build-context datalink-socket=../datalink-socket`, which copies
`lib/`). These surfaces are what isis4r speaks to; a change that renames or
reshapes one breaks it, so change them only on purpose and in step.

- `Datalink::MAC.new(str)`, value equality, usable as a Hash key.
- `Datalink::Frame.ieee_802_3(dst:, src:, payload:)`, and `Frame#sdu`,
  which returns the 802.3 payload.
- `Datalink::LLC`, including `LLC.parse(bytes) => [llc, remaining]` and
  the SAP constants (`SAP_ISIS`).
- `Datalink::Socket.new(name, backend: :loopback, wire:, recv_timeout:)`,
  then `open`, `send`, `recv` (a captured frame whose `frame` parses it),
  and `each_frame`. A captured frame also has `packet_type` and
  `outgoing?`, added for vtep4r; isis4r does not read them.
- `Datalink::Backends::Loopback::Wire`, the shared medium two sockets pair
  on to simulate a segment.

## Rules for agents

The same rules hold in every protocol repository, word for word. What
this repository adds follows them.

- Work on a branch named `claude/<short-topic>`. Never push to master,
  nor to a long `develop-` branch.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in `docs/design/<topic>.md`, here
  or in routescope's, approved by the owner before any code.
- Update a branch by rebasing on the branch its pull request goes
  into, and pushing with `--force-with-lease`. Do not merge that
  branch into it.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`, with their errata
  in `specs/errata/`.
- Measure rather than recall: counts, timings, what a router sends,
  what tcpdump prints. If a command can print it, do not write it from
  memory.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Edit this file with the `Edit` tool, one passage at a time. A script
  that rewrote several passages at once corrupted bgp4r's (bgp4r
  #188); a scripted edit must check its result, not only its match.
- A plan that spans sessions goes in this file, under "Where the work
  is going", as phases with their status.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master, `vtep4r` included. To run a branch or
   a commit, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`. Leave no change
   or untracked file there: every image built from that checkout is then
   marked edited, and a bundle's manifest says `+edited` (routescope #564).
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. A compose lab's fork shares the one compose project, so it
   starts only when no other compose lab runs. Edit the copy, and
   `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

