# SSH gateway for legacy lab services

The gateway accepts modern SSH public-key authentication on a host loopback port. The SSH login name selects a fixed route with its own authorized keys. Clients can open sessions on their assigned route. The gateway rejects SSH port forwarding and agent forwarding.

| Route | What the client can open | Upstream transport |
| --- | --- | --- |
| `ssh` | Interactive shells, commands, and SFTP | SSH-2 with a pinned server host key and a separate gateway identity |
| `serial` | An exclusive interactive console | Raw bytes on a configured TCP or Unix endpoint |
| `telnet` | An interactive terminal | TCP with Telnet echo, terminal type, window size, and newline handling |

Keep serial and Telnet endpoints on the private side of the gateway. For a Lab byte channel, an operator can attach `channel.expose_tcp` and point a serial route at its loopback port. That adapter owns one connection. Reconnecting requires a fresh byte channel and adapter, or a reconnectable console service.

## Configure

Generate a gateway host key and a separate identity for each upstream SSH account. Enroll the upstream identity's public key on the target and obtain its host public key from a trusted console. Store the gateway's private keys with owner-only permissions.

```sh
ssh-keygen -t ed25519 -f gateway_host_key
ssh-keygen -t ed25519 -f appliance_upstream_key
```

Save a configuration such as the following as `gateway.json`. Relative paths are resolved from the configuration directory. Key files use the OpenSSH public key format. Use plain public-key records in the route's authorization file.

```json
{
  "listen": "127.0.0.1:22278",
  "host_key": "gateway_host_key",
  "routes": {
    "appliance": {
      "type": "ssh",
      "address": "127.0.0.1:22276",
      "user": "root",
      "identity": "appliance_upstream_key",
      "host_key": "appliance_host_key.pub",
      "authorized_keys": "appliance_users.pub"
    },
    "installer-console": {
      "type": "serial",
      "network": "unix",
      "address": "/run/user/1000/lab-console.sock",
      "authorized_keys": "console_users.pub"
    },
    "terminal": {
      "type": "telnet",
      "address": "127.0.0.1:2323",
      "authorized_keys": "terminal_users.pub"
    }
  }
}
```

An SSH target that requires RSA/SHA-1 can set `"legacy_rsa": true` for that upstream connection. A target that requires 2048-bit Diffie-Hellman with SHA-1 can set `"legacy_kex": true`. Both options apply to the selected upstream. The gateway's frontend continues to require modern algorithms.

## Serve over the tailnet

```sh
go run ./cmd/sshproxy -config gateway.json
```

Publish its loopback port with [Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve).

```sh
tailscale serve --bg --tcp=22077 tcp://127.0.0.1:22278
ssh -p 22077 appliance@lab-host
```

The client verifies the gateway's host key. The gateway reports its SHA-256 fingerprint on startup. Configuration and authorized keys are read when the process starts.
