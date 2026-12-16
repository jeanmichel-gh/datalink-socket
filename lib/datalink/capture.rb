# frozen_string_literal: true

require "json"
require "optparse"
require "time"
require "datalink/ether_type"
require "datalink/capture/fields"
require "datalink/capture/ethernet"
require "datalink/capture/icmp"

module Datalink
  # datalink-capture: ARP and RARP packets, or with --protocol icmp ICMP
  # and ICMPv6 ones, captured next to a router, dissected, one JSON line
  # each, as bfd4r-capture prints BFD's (routescope
  # docs/design/arp-capture.md and icmp.md):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame"}}   first
  #   {"packet": {"seq":, "time":, "length":, "hex":, "summary":, "fields":, "errors":}}
  #   {"error": "..."}                                            and the exit status is 1
  #
  # routescope runs it in a container of its own that shares the router's
  # network namespace: docker run --network container:NODE, as IMAGE
  # capture -i IFACE, and IMAGE capture --protocol icmp -i IFACE for ICMP.
  # Bare stays ARP, so the helpers before the selector keep working
  # (routescope docs/design/icmp.md, "The capture selector").
  #
  # Not loaded by datalink.rb: a program on the library has no use for it.
  module Capture
    # ARP and RARP, untagged, under one VLAN tag, or under two (QinQ). A
    # filter of "arp or rarp" alone reads the EtherType at offset 12, so it
    # drops every tagged frame; "vlan" moves the offset past a tag.
    FILTER = "arp or rarp or (vlan and (arp or rarp or (vlan and (arp or rarp))))"
    # On "any", Linux cooked capture v1, which tcpdump 4.99 refuses "vlan"
    # on ("no VLAN support for Linux cooked v1"). A tag the kernel holds
    # apart from the frame (an ARP sent on eth0.100, or any received
    # frame) is matched by "arp or rarp", and libpcap puts it back after
    # the cooked header. A tag inside the frame as a raw socket sends it
    # matched no test of the protocol in the kernel's filter, measured:
    # not arp, not "link[14:2] = 0x8100", not "vlan"; but it passed "not
    # (ip or ip6)". So the kernel keeps what is not IP, and the helper
    # drops what it does not read as ARP or RARP (Capture.run).
    FILTER_ANY = "arp or rarp or not (ip or ip6)"

    # ICMP and ICMPv6, unlabelled, under one label, or under two
    # (routescope docs/design/icmp.md, amendment 3). tcpdump's "mpls" moves
    # the offsets of everything after it, across "or" too, measured with
    # tcpdump -d: the second "mpls" clause tests the bottom of stack bit
    # at offset 20, two labels in. On l3vpn-lab's pe1 eth1, "icmp or
    # icmp6" kept none of a VPN ping's six frames, this kept all six.
    # A tagged frame is not matched: a "vlan" before an "mpls" moves it
    # behind a tag, and one after it is refused ("no VLAN match after
    # MPLS"). Release 1 states that limit.
    FILTER_ICMP = "icmp or icmp6 or (mpls and (icmp or icmp6)) or (mpls and (icmp or icmp6))"
    # On "any", the kernel keeps ICMP and every labelled frame, and the
    # helper drops what it does not read as ICMP (Capture.run), as ARP's
    # FILTER_ANY does. libpcap takes no "mpls" on Linux cooked capture v1
    # ("no MPLS support for Linux cooked v1", tcpdump 4.99.5, measured
    # 2026-12-16), so the label EtherTypes are named by number: on that
    # link "ether proto" reads the cooked header's protocol field.
    FILTER_ICMP_ANY = "icmp or icmp6 or ether proto 0x8847 or ether proto 0x8848"
    PROTOCOLS = %w[arp icmp].freeze

    # pcap link types: Ethernet, and Linux cooked capture (tcpdump -i any).
    LINKS = { 1 => "ethernet", 113 => "sll" }.freeze

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE.
    def run(argv, out: $stdout)
      argv = argv.drop(1) if argv.first == "capture"
      opts = { interface: "eth0", filter: nil, count: nil, file: nil, protocol: "arp" }
      OptionParser.new do |o|
        o.banner = "usage: datalink-capture [--protocol arp|icmp] [-i IFACE] [-r FILE] [-f FILTER] [-c N]"
        o.on("-p", "--protocol NAME", PROTOCOLS, "arp (the default) or icmp") { opts[:protocol] = _1 }
        o.on("-i", "--interface IFACE", "where tcpdump captures, eth0 by default") { opts[:interface] = _1 }
        o.on("-r", "--read FILE", "a pcap file, - for stdin, in place of tcpdump") { opts[:file] = _1 }
        o.on("-f", "--filter EXPR", "tcpdump's filter; by default the protocol's own") { opts[:filter] = _1 }
        o.on("-c", "--count N", Integer, "stop after N packets") { opts[:count] = _1 }
      end.parse!(argv)
      # Only the default filter on any keeps frames that are not the
      # protocol's; those are dropped here, and seq counts what is printed.
      only = opts[:filter].nil? && opts[:interface] == "any"
      icmp = opts[:protocol] == "icmp"
      opts[:filter] ||= filter(opts[:interface], opts[:protocol])
      out.sync = true if out.respond_to?(:sync=)
      io, pid = source(opts)
      # The capture line comes once tcpdump's pcap header is read, so once
      # tcpdump has the interface open (routescope
      # docs/design/capture-several.md, contract 2).
      reader = Pcap.new(io)
      link = LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: "frame" })
      seq = 0
      reader.each do |rec|
        dissect = icmp ? IcmpDissect.new(rec.data, link: link) : Dissect.new(rec.data, link: link)
        next if only && !(icmp ? dissect.icmp? : dissect.resolution?)

        seq += 1
        out.puts JSON.generate(packet: { seq: seq, time: rec.time.utc.iso8601(6), length: rec.length,
                                         hex: rec.data.unpack1("H*") }.merge(dissect.to_h))
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        Process.kill("TERM", pid) rescue nil
        Process.wait(pid) rescue nil
      end
    end

    # The pcap stream: a file, stdin, or tcpdump on the interface.
    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == "-"
      return [File.open(opts[:file], "rb"), nil] if opts[:file]

      r, w = IO.pipe
      pid = Process.spawn(*tcpdump(opts), out: w, err: File::NULL)
      w.close
      [r, pid]
    rescue Errno::ENOENT
      raise ArgumentError, "tcpdump is not installed here"
    end

    # The default filter of +protocol+ on +interface+.
    def filter(interface, protocol = "arp")
      if protocol == "icmp" then interface == "any" ? FILTER_ICMP_ANY : FILTER_ICMP
      else interface == "any" ? FILTER_ANY : FILTER
      end
    end

    # tcpdump's command. On "any" it takes Linux cooked capture v1: tcpdump
    # 4.99 with libpcap 1.10 writes v2 there (link type 276) unless told.
    def tcpdump(opts)
      link = opts[:interface] == "any" ? ["-y", "LINUX_SLL"] : []
      ["tcpdump", "-U", "-n", "-s", "0", *link, "-w", "-", "-i", opts[:interface], *opts[:filter].split]
    end

    # The classic pcap format, as tcpdump -w writes it, read one record at
    # a time from an IO, so it works on a live pipe. Backends::PcapFile
    # reads a whole file of Ethernet in microseconds; this reads a stream,
    # Linux cooked capture and nanoseconds too.
    class Pcap
      class Error < StandardError; end

      Record = Struct.new(:time, :data, :length, keyword_init: true)

      # Microsecond and nanosecond pcap: the fraction's units per second.
      MAGIC = { 0xa1b2c3d4 => 1_000_000, 0xa1b23c4d => 1_000_000_000 }.freeze
      MAX_RECORD = 262_144

      attr_reader :link

      def initialize(io)
        @io = io
        head = read(24) or raise Error, "no pcap header: the capture produced nothing"
        @order = MAGIC.key?(head.unpack1("V")) ? "V" : "N"
        @frac = MAGIC[head.unpack1(@order)] or raise Error, format("not a pcap stream (magic 0x%08x)", head.unpack1("V"))
        @link = head.byteslice(20, 4).unpack1(@order)
      end

      def each
        return enum_for(:each) unless block_given?

        while (rec = self.next)
          yield rec
        end
      end

      # The next record, or nil at the end of the stream.
      def next
        h = read(16) or return nil
        sec, frac, incl, orig = h.unpack(@order * 4)
        raise Error, "a record of #{incl} octets: the stream is damaged" if incl > MAX_RECORD

        data = read(incl) or return nil
        Record.new(time: Time.at(sec, frac * (1_000_000_000 / @frac), :nsec), data: data, length: orig)
      end

      private

      def read(n)
        return String.new if n.zero?

        buf = @io.read(n)
        buf && buf.bytesize == n ? buf.b : nil
      end
    end

    # One frame dissected, down to its ARP or RARP packet: Ethernet by
    # Capture.ethernet, or the Linux cooked header, then
    # Capture.address_resolution. What does not
    # parse becomes a "data" field and the reason goes to errors; a frame
    # never raises.
    #
    #   Capture::Dissect.new(octets, link: "ethernet").to_h
    #   # => { summary:, length:, fields: [...], errors: [...] }
    class Dissect
      def initialize(octets, link: "ethernet")
        @b = octets.b
        @fields = []
        @errors = []
        @summary = nil
        link == "sll" ? cooked : ethernet
      end

      # Whether the frame held an ARP or RARP packet, whole or not.
      def resolution? = !@summary.nil?

      def to_h
        { summary: @summary || "not ARP or RARP", length: @b.bytesize, fields: @fields, errors: @errors }
      end

      private

      def f(...) = Capture.field(...)
      def u16(off) = @b.byteslice(off, 2).unpack1("n")
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))

      def rest(off, name)
        @fields << f(name, off, @b.bytesize - off, hex(off, @b.bytesize - off)) if off < @b.bytesize
      end

      def short(len, what)
        return false if @b.bytesize >= len

        @errors << "#{what}: needs #{len} octets, the frame has #{@b.bytesize}"
        rest(0, "data")
        true
      end

      def ethernet
        r = Capture.ethernet(@b)
        @fields.concat(r[:fields])
        @errors.concat(r[:errors])
        @summary = r[:resolution]
        not_resolution(r[:ether_type]) if r[:ether_type] && !@summary
      end

      def cooked
        type, off = sll
        return unless off

        r = Capture.ether_payload(@b, type, off, 0)
        @fields.concat(r[:fields])
        @errors.concat(r[:errors])
        @summary = r[:resolution]
        not_resolution(type) unless @summary
      end

      def not_resolution(type) = @errors.unshift(format("ethertype 0x%04x is not ARP or RARP", type))

      def sll
        return [nil, nil] if short(16, "Linux cooked header")

        kids = [f("packet type", 0, 2, u16(0)), f("link type", 2, 2, u16(2)), f("address length", 4, 2, u16(4)),
                f("address", 6, 8, hex(6, 8)), f("protocol", 14, 2, u16(14), format("0x%04x %s", u16(14), EtherType.name(u16(14))))]
        @fields << f("Linux cooked capture", 0, 16, nil, nil, children: kids)
        # On "any", libpcap puts a frame's VLAN tag back after the protocol
        # field: 0x8100, then the tag's TCI and the EtherType inside.
        type = u16(14)
        off = 16
        while [EtherType::VLAN, EtherType::QINQ].include?(type) && off + 4 <= @b.bytesize
          type = u16(off + 2)
          @fields << f("VLAN", off, 4, nil, "VLAN #{u16(off) & 0x0fff}",
                       children: [f("tag control", off, 2, u16(off), "VLAN #{u16(off) & 0x0fff}, priority #{u16(off) >> 13}"),
                                  f("ethertype", off + 2, 2, type, format("0x%04x %s", type, EtherType.name(type)))])
          off += 4
        end
        [type, off]
      end
    end
  end
end
