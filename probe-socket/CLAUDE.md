# nos-probe-socket — raw ICMP and UDP sockets for `nos-probed`

No NOS dependencies; every `unsafe` block of the probe feature lives here. Excluded from coverage (only a real kernel runs it: `nos-e2e ping`).

- `ProbeSocket::open(v6, udp, &Bind)`: raw ICMP/ICMPv6 (filtered to echo reply, unreachable, time exceeded) or a UDP probe socket; `SO_BINDTODEVICE`, a local source, DF bit.
- TTL is set per send. A raw IPv4 receive strips the IP header and returns its TTL; IPv6 takes the hop limit from the cmsg.
- Never `IP_HDRINCL`, never `SO_BROADCAST`.
