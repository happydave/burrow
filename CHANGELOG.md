# Changelog

Versions before 1.0 may change the API.

## Unreleased

### Added

- `ParseConfig`, for a configuration already in memory: it reads the CA, certificate and key through
  a caller's function, given each path as written, and applies every check `LoadConfig` does.
  `LoadConfig` is now built on it, with the same results and messages.

## v0.1.0 (2026-11-30)

The first release. It supports one server profile: UDP, plain control packets, TLS 1.3 with a
client certificate, key method 2 with exporter keys, a P_DATA_V2 AES-GCM data channel and topology
p2p. The README lists what is supported and what is not.

### Included

- `Connect` and `Tunnel`:
  - `DialContext`, `ListenTCP` and `ListenUDP` over a userspace network stack, needing no privilege;
  - raw IP packets as the alternative;
  - events, counters, and stage-labelled errors.
- Failover across an ordered remote list, only while no server has answered.
- Keepalive, renegotiation from either side with at most two keys live, and EXIT on close when the
  server supports it.
- `LoadConfig` for the supported subset of `.ovpn` files.
- `Redialer`, which reconnects with a backoff and stops on errors retrying cannot fix, HALT among
  them.
- An admission guard that keeps attempts under a server's ban on repeated refused connects, with a
  memory store and a file store shared by processes on one host.
- Fuzz targets for every parser of network or file input.
- CI on Linux, macOS and Windows; an interop harness against OpenVPN 2.7.0 and 2.6.19 servers in
  rootless containers with no TUN device.

### Known limits

- **Tested servers:** only the OpenVPN 2.7.0 and 2.6.19 servers of the interop harness.
- **TLS:** 1.3 only. The data keys' derivation under TLS 1.2 has not been tested.
- **File store:** it needs `flock`, so it works on Unix systems only. Elsewhere it refuses every
  attempt with an error saying so.
- **Upload throughput** varies widely in the harness, for a cause not yet confirmed
  ([docs/measurements.md](docs/measurements.md)).
- **Control packets over IPv6** can be 20 bytes over OpenVPN's default 1250-byte bound for an IP
  datagram (`docs/spec-notes.md` §18.1).
- **The interop harness** runs on Linux only. On macOS and Windows, CI runs the unit tests.
