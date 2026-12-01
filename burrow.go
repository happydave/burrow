// Package burrow is a client for the OpenVPN protocol that needs no
// privileged access: no root, no TUN device and no change to the host's
// routing or DNS. Traffic runs through a userspace TCP/IP stack inside the
// process.
//
// # Connecting
//
// Connect takes a Config and returns an established Tunnel. A Config can
// be built directly, or read from an .ovpn file with LoadConfig, which
// reports the host and device directives it ignores and refuses anything
// outside the supported profile. A Redialer keeps one configuration
// connected, with a backoff between attempts. A Supervisor runs a Redialer
// for the caller and hands out UDP sockets that last across reconnects.
//
// # Using the tunnel
//
// Tunnel.DialContext, ListenTCP and ListenUDP run over the tunnel's
// network stack; DialContext fits net/http's Transport. With
// Config.RawPackets, the tunnel carries IP packets through ReadPacket and
// WritePacket instead, for a caller with its own stack. Events, Stats,
// Done and Err report what the tunnel is doing and why it ended. Errors
// are *Error values with the stage and kind of the failure.
//
// # The supported profile
//
// UDP to an ordered list of remotes; plain control packets with TLS 1.3
// and a client certificate, checked as remote-cert-tls server asks; key
// method 2 with keys from the TLS exporter; P_DATA_V2 with AES-256-GCM or
// AES-128-GCM; topology p2p; keepalive, renegotiation from either side,
// and EXIT on close. The README lists what is not supported.
//
// # Admission guard
//
// Every attempt passes an admission guard that counts refused attempts
// per ban domain and refuses one that would exceed its policy, so a client
// stays under a server's ban on repeated refused connects. The guard
// cannot be turned off; a Config can loosen its policy. Its history can be
// shared by several hosts through an AdmissionStore of the caller's own,
// whose contract that interface documents.
//
// Versions before 1.0 may change the API.
package burrow
