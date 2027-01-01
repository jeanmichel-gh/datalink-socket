# Image for the datalink-socket command-line tools (arp-scan, arp-spoof).
#
# The gem itself is a Ruby library; this image exists so the CLIs can run
# without a local Ruby setup. Raw layer 2 from a container is limited:
# the tools need both NET_RAW and the host network to see real traffic.
#
#   docker build -t datalink-socket .
#   docker run --rm --net=host --cap-add=NET_RAW datalink-socket \
#     arp-scan -i eth0 -s 192.168.1.10 -m 00:11:22:33:44:55 192.168.1.0/24
#
# The capture target is datalink-capture with tcpdump: ARP and RARP, or
# with --protocol icmp ICMP and ICMPv6, labelled or not, captured next to
# a router and dissected, one JSON line each (routescope
# docs/design/arp-capture.md and icmp.md):
#
#   docker build --target capture -t datalink-capture .
#   docker run --rm --network container:ROUTER --cap-add NET_RAW datalink-capture -i eth0
#   docker run --rm --network container:ROUTER --cap-add NET_RAW datalink-capture --protocol icmp -i eth1
#
FROM ruby:3.3-slim AS tools

LABEL org.opencontainers.image.source="https://github.com/jeanmichel-gh/datalink-socket" \
      org.opencontainers.image.description="Layer-2 Ethernet toolkit: datalink socket, ARP/RARP, spoof/MITM CLIs" \
      org.opencontainers.image.licenses="BSD-2-Clause"

WORKDIR /src
COPY . .

# Build and install the gem, then drop the source. No native extensions,
# so no build toolchain is needed.
RUN gem build datalink-socket.gemspec \
    && gem install --local --no-document ./datalink-socket-*.gem \
    && rm -rf /src

WORKDIR /
CMD ["sh", "-c", "echo 'datalink-socket: run arp-scan or arp-spoof.'; echo 'Needs --net=host --cap-add=NET_RAW. See https://github.com/jeanmichel-gh/datalink-socket'"]

# ---- the capture: docker build --target capture. tcpdump needs
# CAP_NET_RAW, given at run time (--cap-add NET_RAW); it runs as root for
# it. routescope runs it as IMAGE capture -i IFACE for ARP, and IMAGE
# capture --protocol icmp -i IFACE for ICMP; the word "capture" is dropped.
FROM tools AS capture
LABEL org.opencontainers.image.title="datalink-capture" \
      org.opencontainers.image.description="ARP, RARP, ICMP and ICMPv6 packets captured and dissected, as JSON lines"
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["datalink-capture"]

# ---- the CLIs, the default target, as before.
FROM tools
