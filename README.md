# dausos-cli

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

Command-line client for the Dausos VPN. It opens a session against a Dausos server over HTTPS, brings up a tunnel
interface, and routes all IPv4 traffic through it. Setup comes from two JSON files: options and credentials.

It runs on Linux, macOS, and Windows. It creates a tunnel interface and changes the routing table, so it must run as
root (Linux, macOS) or elevated (Windows). On Windows the data path is the Dausos kernel driver, which this binary can
also install and remove.

The session, key exchange, and tunnel live in the `dausos-client`, `dausos-crypto`, and `dausos-core` modules.
This repository is the program around them: options, tunnel interface, routes, DNS, and the firewall.

## Quick start

Requires Go 1.27.4 or newer.

On Linux and macOS, replace the placeholders in `options.json` and `auth.json` after copying them and before running
the client.

```bash
go build -o dausos-cli .
cp examples/options.json.dist options.json
cp examples/auth.json.dist auth.json
sudo ./dausos-cli -options options.json -auth auth.json
```

On Windows, the build uses cgo. Open PowerShell in the repository directory. Make sure `gcc` on `PATH` targets your
Windows architecture, or set `CC` to the path of a compatible C compiler.

```powershell
$env:CGO_ENABLED = '1'
go build -o dausos-cli.exe .
Copy-Item .\examples\options.json.dist .\options.json
Copy-Item .\examples\auth.json.dist .\auth.json
```

Replace the placeholders in both files and [install the signed Windows driver](#windows-kernel-driver). Then open
PowerShell as Administrator, return to the repository directory, and run the client.

```powershell
.\dausos-cli.exe -options options.json -auth auth.json
```

Both flags are required. The client stays connected until it receives Ctrl+C, `SIGTERM` or `SIGHUP`, then disconnects
the session and removes the routes and DNS settings it added.

While connected, the client reconnects on its own when:

- the session expires,
- `gateway_interface` gets its network back, or its addresses or default gateway change, for example when roaming to
  another network,
- the machine wakes from a sleep of 5 seconds or more.

Before each reconnect the host route to the server is moved to the current gateway (macOS and Windows). While
`gateway_interface` has no network, no reconnect is sent. A failed reconnect is retried until it succeeds. The wait
between attempts is random, between half and all of a delay that doubles from 1 second up to 15 seconds; a new trigger
(network change, wake, or the `reconnect` command) retries at once and resets the delay. Traffic stays blocked in the
meantime.

Typing `reconnect` followed by Enter requests a reconnect by hand.

Typing `stats` followed by Enter prints the cumulative traffic counters: bytes sent and received on the wire (nonce,
ciphertext and tag, without IP and UDP headers).

Errors in the options or auth file exit with code 2. Anything that fails later exits with code 1.

## Configuration

### Options file

| Field               | Meaning                                                                                                                                                                                                                                                                                              |
|---------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `server_hostname`   | Server hostname. Used for TLS and for validating the server certificate. Required.                                                                                                                                                                                                                   |
| `server_address`    | Server IP address to dial. Empty resolves `server_hostname` once at startup.                                                                                                                                                                                                                         |
| `server_port`       | Server HTTPS port for the control plane. Default: `443`.                                                                                                                                                                                                                                             |
| `alpn`              | Extra ALPN protocol names offered in the TLS handshake, after `http/1.1`. Default: none. The Dausos server does not use them; set this only when something in front of the server routes by ALPN.                                                                                                    |
| `pqs_root_file`     | ML-DSA-87 root certificate the server's TLS certificate chain is verified against. The file may hold several roots; the system roots are not used. PEM `CERTIFICATE`. A relative path is resolved against the working directory. Required.                                                           |
| `shared_aead_label` | Label mixed into the session key derivation. Must match the server exactly. Required.                                                                                                                                                                                                                |
| `gateway_interface` | Name of the physical interface that reaches the server, for example `eth0`, `en0`, or `Ethernet`. The control connection and, on Linux and macOS, the tunnel sockets are bound to it so they stay outside the tunnel; on Windows the driver's sockets follow the host route to the server. Required. |
| `tun_name`          | Tunnel interface name. Default: `utun15` on Linux and macOS, `Dausos` on Windows.                                                                                                                                                                                                                    |
| `dns`               | DNS servers to use while connected, as a list of IP addresses. Required. Use IPv4 addresses outside the local network, such as `1.1.1.1`; others bypass the tunnel or fail.                                                                                                                          |
| `firewall`          | Block traffic outside the tunnel while connected, IPv6 included; see [Firewall](#firewall). Default: `false`.                                                                                                                                                                                  |
| `link_mtu`          | MTU of the underlying network link. Default: `1500`.                                                                                                                                                                                                                                                 |
| `encryption`        | `aegis256x2`, `chacha20poly1305`, or `aes256gcm`. Default: `aegis256x2`; on Windows `aes256gcm`, the only value the kernel driver accepts.                                                                                                                                                           |
| `server_timeout`    | Control request timeout, in seconds. Default: `10`.                                                                                                                                                                                                                                                  |
| `workers`           | Encrypt and decrypt worker count. Default: `1`.                                                                                                                                                                                                                                                      |
| `streams`           | Number of UDP streams to request. Default: `1`. The server caps it at its `max_multistream`.                                                                                                                                                                                                         |
| `tun_readers`       | Number of tunnel readers. Default: `1`.                                                                                                                                                                                                                                                              |
| `keepalive_seconds` | How often, in seconds, an empty encrypted packet is sent on every UDP stream to keep its NAT mapping open. Default: `0`, which sends none on a timer.                                                                                                                                                |
| `log_level`         | `-4` debug, `0` info, `4` warning, `8` error. Default: `0`.                                                                                                                                                                                                                                          |

To find the name for `gateway_interface`, look at the default route: `ip route show default` on Linux (the name
after `dev`), `route -n get default` on macOS (the `interface:` line), and
`(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).InterfaceAlias` in PowerShell on Windows.

### Auth file

The credentials sent to the server:

```json
{
  "username": "alice",
  "password": "secret"
}
```

Both fields are required. The file holds the password in plain text, so keep it readable only by the user that runs the
client.

## Windows kernel driver

Windows needs the signed Dausos driver package installed before the first connect. From the repository directory in
PowerShell as Administrator, replace `C:\path\to\dausos.inf` with the path to the extracted driver's INF file.

```powershell
.\dausos-cli.exe install "C:\path\to\dausos.inf"
```

To list or remove installed driver packages, use the following commands as needed.

```powershell
.\dausos-cli.exe versions
.\dausos-cli.exe remove
```

`install` installs the package, `versions` lists the installed package versions, and `remove` deletes them and reports
when Windows needs a reboot. These commands take no options or auth file. On Linux and macOS they print an error and
exit with code 1.

While connected, the driver's log messages are printed together with the client's.

## How it works

### Control plane

The client uses the HTTPS transport of `dausos-client` on `server_port`: TLS 1.3 with the `SecP384r1MLKEM1024` key exchange.
It calls `/connect` to open a session, `/rekey` on the interval the server returns, and `/disconnect` on exit.

The server authenticates the TLS handshake with an ML-DSA-87 certificate chain. The client verifies that chain against
`pqs_root_file` alone, before it sends anything: the leaf must chain to a root in that file and list `server_hostname`
as a subject alternative name; the common name is not used. The system roots are never consulted, and the client refuses
a `pqs_root_file` that is not ML-DSA-87. To create a root and a server chain, see
[ML-DSA-87 certificates with OpenSSL](https://github.com/surfshark/dausos-server/blob/main/docs/certificates.md) in dausos-server.

### Tunnel and routes

After the session opens, the client assigns the address the server returned to the tunnel interface, sets its MTU, and
adds:

- a host route to the server through the current default gateway, so tunnel packets do not loop back into the tunnel (
  macOS and Windows; on Linux the bound socket is enough),
- `0.0.0.0/1` and `128.0.0.0/1` through the tunnel, which override the default route without replacing it,
- `::/1` and `8000::/1` as unreachable routes on Linux, reject routes on macOS, and routes into the tunnel on Windows,
  where the driver drops IPv6. The tunnel carries only IPv4, so IPv6 beyond the local network is blocked.

DNS is set with `resolvectl` on Linux (systemd-resolved is required), `scutil` on macOS, and on the tunnel adapter on
Windows.

Without `firewall`, the client does not restrict forwarding: on a host that forwards packets, the server side can reach
the networks behind it. The operating system may also still send DNS queries to the servers of other interfaces, outside
the tunnel.

All of it is removed on exit. If the process is killed without a chance to clean up, whatever is attached to the tunnel
interface disappears with it. The host route to the server, the IPv6 block routes on Linux and macOS, and the DNS entry
on macOS stay until they are removed by hand or the machine reboots.

### Firewall

With `firewall` set to `true`, while connected, firewall rules allow only traffic through the tunnel, traffic to and from
the server address (on Windows, the client process; on Linux and macOS, root's TCP and UDP sockets), loopback, DHCP and DHCPv6,
and IPv6 neighbour discovery.
Everything else is blocked, IPv6 included.

#### Windows

Windows Filtering Platform rules. The client's connection to the server is allowed by process, so no other program can
use it.

Windows removes the rules when the client exits or is killed, so there is nothing to reset.

#### macOS

`pf` rules in the anchor `com.apple/100.dausos`. Only `root` TCP and UDP sockets may reach the server address. The
connect fails if the main `pf` ruleset has no `anchor "com.apple/*"` rule; the default `/etc/pf.conf` has it.

If the client is killed, the rules stay in place. The next start removes them, and so does:

```bash
sudo pfctl -a com.apple/100.dausos -F rules
```

#### Linux

`nftables` rules in the table `inet dausos`. Only root TCP and UDP sockets may reach the server address (outbound `meta l4proto { tcp, udp } meta skuid 0 accept`, inbound `meta l4proto { tcp, udp } accept`). Forwarded traffic, such as from
containers, is allowed only into the tunnel, and only replies are forwarded back from it. Containers and virtual machines
cannot reach the host.

If the client is killed, the table stays in place. The next start removes it, and so does:

```bash
sudo nft delete table inet dausos
```

### Platform notes

- **Linux** needs `/dev/net/tun`, the `ip` command and `resolvectl`, and `nft` when `firewall` is set.
- **macOS** tunnel names are `utunN`. If that unit is taken the connect fails; pick another `N`. A name in any other
  form gets the next free unit.
- **Windows** runs on x64 and ARM64. Routes, the tunnel address, its MTU and DNS are set through the IP Helper API.

## Connecting to Surfshark's servers

With a Surfshark account, the client connects to Surfshark's own Dausos servers. The root certificate and the
settings are in [Connecting to Surfshark's servers](https://github.com/surfshark/dausos#connecting-to-surfsharks-servers)
in the dausos repository.

## Before connecting

- `server_hostname` matches a name in the server's ML-DSA-87 leaf certificate, and `pqs_root_file` holds the root that leaf
  chains to.
- `shared_aead_label` is identical to the server's.
- `server_port` is the port of the server's `listen` address.
- `gateway_interface` is up and has a default route.
- On Windows, the driver package is installed.

## Specification

Implements the client side of
the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md).

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V.
See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).
