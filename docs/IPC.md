# Relay local IPC contract

The UI and privileged routing service communicate with versioned JSON envelopes over a Windows named pipe. The transport is intentionally separate from the message schema so a loopback test transport can be used during development.

The production transport name is `\\.\pipe\relay-routing-v1`. Frames are a
little-endian `u32` payload length followed by one UTF-8 JSON envelope. The
transport rejects zero-length and frames larger than 1 MiB, flushes replies
before disconnecting, and retries pipe discovery during the caller's timeout.

The runnable service host is `cargo run --bin relay-service`.

## Envelope

```json
{
  "version": 1,
  "request_id": "req-123",
  "body": { "SetRunning": { "running": true } }
}
```

- `version` is the schema version.
- `request_id` is echoed in the reply.
- `body` is one `Command` variant.

## Commands

- `Ping`
- `SetRunning { running }`
- `ApplyRules { rules }`
- `CheckProxy { endpoint }`

## Replies

- `Pong`
- `Accepted`
- `Health { health, latency_ms, error }`
- `Error { message }`

Proxy secrets never cross this interface. The UI sends `password_ref`, and the routing service resolves it through the platform credential provider before opening a tunnel.
