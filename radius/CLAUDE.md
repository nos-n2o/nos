# nos-radius — RADIUS client

RFC 2865 login, RFC 2866 accounting, RFC 3579 Message-Authenticator, over UDP. No NOS dependencies (like `nos-password`): callers pass servers and strings and get a verdict. Used by `nos-watchdogd`'s login broker (#1153).

## API

| Item | Role |
|------|------|
| `authenticate(servers, user, password, nas_id)` | Access-Request; `Ok(Accepted)` (attributes via `attr(ty)`), `Err(Rejected)` (a server said no: final), `Err(Unreachable)` (nobody gave a valid answer: the caller may try the next backend), `Err(PasswordTooLong)` (> 128 bytes, RFC 2865 §5.2) |
| `account(servers, attrs)` | Accounting-Request (RFC 2866); `true` once a server acknowledged it. Emitter: `watchdog/src/accounting.rs` |
| `Server { addr, secret, timeout, retries, vrf, require_message_authenticator }` | Tried in list order; `retries` are extra attempts per server, one request built per server: every retry is byte-identical (RFC 2865 §3) |
| `Packet` | `reply_is_genuine(.., require_ma)` checks the Response Authenticator and the reply's Message-Authenticator (`require_ma`: Access replies) |
| `serve_stub` / `StubUser` | The scripted server behind `nos-radius-stub`: fixed users, role out as Filter-Id, strict (drops a request without User-Name, NAS identity, valid Message-Authenticator, or accounting attrs), answers every complete Accounting-Request |

## Rules

- MD5 and HMAC-MD5 are the protocol's own primitives. Access-Requests carry the Message-Authenticator FIRST; an Access reply without one is ignored unless `require_message_authenticator` is false (#1860); a bad authenticator is ignored, never a reject.
- The Message-Authenticator is exactly 18 bytes: `decode` rejects other lengths (#1970).
- Access-Challenge is not supported and counts as a reject.
- The client binds in the default network namespace unless `Server.vrf` names a Linux VRF device (`SO_BINDTODEVICE`).
- `nos-radius-stub` is dev-image only (manifest `dev.binaries`), never in a production image.
