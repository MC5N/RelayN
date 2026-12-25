# Relay local IPC contract

The UI and routing-service host communicate with versioned JSON envelopes over a Windows named pipe. The transport and message schema are kept separate, while the current integration uses the real named-pipe transport.

The production transport name is `\\.\pipe\relay-routing-v2`. Frames are a
little-endian `u32` payload length followed by one UTF-8 JSON envelope. The
transport rejects zero-length and frames larger than 1 MiB. Reads and writes
use overlapped I/O with a five-second deadline. After receiving a reply, the
client sends a one-byte acknowledgement before the server disconnects, so the
reply is not lost when the service closes the pipe immediately after writing.
The client retries pipe discovery until its connection timeout expires.

The runnable service host is `cargo run --bin relay-service` on Windows. Its
current implementation handles one command per connection. It provides
proxy health checks and service lifecycle operations. The desktop owns live
routing via `RuleEngine`, WinINet settings and `TunnelController`. The service
does not install a WFP callout. Legacy routing commands remain decodable
for compatibility and return an explicit error.

## Envelope

```json
{
  "version": 2,
  "request_id": "req-123",
  "body": "Ping"
}
```

- `version` is the schema version.
- `request_id` is echoed in the reply.
- `body` is one `Command` variant.

## Commands

- `Ping`
- `SetRunning { running }` (legacy, returns `Error`)
- `ApplyRules { rules }` (legacy, returns `Error`)
- `CheckProxy { endpoint }`
- `Shutdown`

## Replies

- `Pong`
- `Accepted`
- `Health { health, latency_ms, error }`
- `Error { message }`

Proxy secrets never cross this interface. The UI sends `password_ref`, and the routing service resolves it through the platform credential provider only when checking proxy health.
