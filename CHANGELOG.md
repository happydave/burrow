# Changelog

Versions before 1.0 may change the API.

## v0.3.0 (2026-12-20)

Fixes to the `Supervisor`, the `Redialer`, the admission guard and the sockets. Two matter most to a
caller upgrading: an admission policy with no window is now an error, and AUTH_FAILED on a running
tunnel now stops the reconnect loop. No exported name or signature changed.

### Changed (breaking)

- AUTH_FAILED on a running tunnel ends the `Redialer`, and so a `Supervisor`, as it already did
  during a connect. Before, burrow tried once more.
- An `AdmissionPolicy` whose window is zero or negative is refused: `Connect`, `Supervise` and
  `Redialer.Next` return an error naming `Config.AdmissionPolicy`, and `AdmissionAllowed` allows
  nothing under it. Before, such a policy allowed every attempt.
- The sockets and connections a `Tunnel` returns are burrow's own types around gVisor's. Their
  methods are the same; a type assertion to a `gonet` type no longer holds.
- `admissiontest` checks more, so a store that passed before may fail now. It requires every outcome
  to be in `Records`, IDs that differ across domains and handles, and a refusal of a policy with no
  positive window.

### Changed

- The `AdmissionStore` documentation states more of the contract: IDs are unique across domains, a
  policy with no positive window is refused, a `Reserve` canceled after it was recorded leaves a
  pending record, and a store bounds its own wait on a network.
- Closing a `Supervisor`, or ending its context, ends its sockets before it closes the tunnel, so a
  read or write that starts while the tunnel is closing fails at once.

### Fixed

- A passed deadline on any socket or connection matches `os.ErrDeadlineExceeded`, as `net`'s own
  do. Before, only `Timeout()` told it apart.
- A write in progress when a `Supervisor`'s socket is closed returns `net.ErrClosed`, and one in
  progress when the `Supervisor` ends returns the error later writes get. Before, either could
  return `ErrNoTunnel`.
- The `ended` event of a tunnel that ends while it is coming up is sent after its `connected` and
  `address changed`, not before.
- The `sharedstore` example's coordinator refuses a reservation whose time is missing, too old or
  more than an hour ahead. Its client, given no HTTP client, uses its own with a 10 second limit, not
  `http.DefaultClient`.
- `ListenUDP` and `ListenTCP` return a nil socket with an error. Before, the socket was a non-nil
  interface holding a nil pointer.

## v0.2.0 (2026-12-02)

A store shared by several hosts can now keep the admission guard's history. A `Supervisor` keeps
UDP sockets working across reconnects. `ParseConfig` reads a configuration whose key files live
elsewhere. The network stack is burrow's own layer on gVisor, which fixes a crash during teardown,
and burrow no longer depends on wireguard-go.

### Changed (breaking)

- `AdmissionStore`'s methods take a `context.Context` first. `Reserve` gets the connect attempt's
  context, so a store that waits on a network ends with the attempt. `Complete` gets a context that
  outlives the attempt, with its own bound, so the outcome is recorded. `AdmissionStore` is now an
  interface declared in `burrow`, and its documentation states the contract a store keeps.
- `Config.DNS` must hold IPv4 addresses; the tunnel is IPv4.

### Changed

- A `Reserve` that fails because the attempt's context has ended is reported as kind `canceled`, not
  `admission refused`.
- The admission guard counts a record whose outcome it does not know as refused. Before, such a
  record was not counted.
- The Redialer gives up on a store error only when it wraps `ErrAdmissionStoreUnusable`, and
  retries every other one. Before, any error matching `fs.ErrNotExist` or `fs.ErrPermission` ended
  it.
- The memory and file stores keep each record for as long as the policy window it was reserved
  under, if that is longer than a day. A window over 24 hours is honoured.
- Names given to `DialContext` resolve through `Config.DNS` with burrow's own DNS client: A records
  only, over UDP with TCP on truncation, each server asked in turn, twice over, never the host's
  resolver or hosts file.
- An IPv6 packet arriving from the server is counted in `StackInjectErrors`; the tunnel is IPv4.
- The file store gives up waiting for its lock when the attempt's context ends. `Complete` waits at
  most 5 seconds; if it gives up, the record stays pending and counts as refused.
- A history file now records each attempt's window. A v0.1.0 process sharing the file rewrites it
  without that field, and widening a window does not bring back records already pruned.

### Removed

- The "ping" network of `Tunnel.DialContext`. It supports tcp and udp.

### Fixed

- A write through a tunnel while it was being torn down could panic the process with "send on
  closed channel". The network stack is now burrow's own layer on gVisor, where an outbound write
  waits for the packet pump as before but can never meet a closed channel. burrow no longer depends
  on wireguard-go.

### Added

- `ParseConfig`, for a configuration already in memory: it reads the CA, certificate and key through
  a caller's function, given each path as written, and applies every check `LoadConfig` does.
  `LoadConfig` is now built on it, with the same results and messages.
- What a store outside this module needs:
  - the guard's decision, `AdmissionAllowed`;
  - the refusal error, `ErrAdmissionRefused`;
  - the outcome values, `OutcomePending`, `OutcomeEstablished`, `OutcomeRefused` and
    `OutcomeNotCounted`.
- `admissiontest`, a conformance suite for an `AdmissionStore`, which the memory and file stores
  pass.
- `examples/sharedstore`, an example store kept by a coordinator over HTTP, for hosts that share one
  source address.
- `Supervise` and `Supervisor`, which own the reconnect loop and hand out UDP sockets that last
  across reconnects:
  - each new tunnel rebinds them at its pushed address and the same port;
  - reads wait through the gap;
  - a write in the gap fails with `ErrNoTunnel`;
  - deadlines carry across.
- The events `connected`, `disconnected`, `address changed` and `attempt failed`, and the `Event`
  fields `Local`, `PrevLocal`, `Remote`, `Err` and `Wait`.
- `ErrAdmissionStoreUnusable`, for a store to mark an error retrying cannot fix, and
  `AdmissionRecord.Window`.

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
