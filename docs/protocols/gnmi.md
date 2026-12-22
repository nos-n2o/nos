# gNMI

`nos-gnmid` serves gNMI (gRPC Network Management Interface): `Capabilities`, `Get`, `Set` and `Subscribe` over mutual TLS. It is the same management plane as the [REST API](../api.md), in the gRPC form that streaming telemetry collectors use.

## Configure

The listener is per routing table, like the REST API. It listens on one address inside that table's VRF.

```
nos(name)> set routing-table rt1 gnmi address 10.50.0.2
nos(name)> set routing-table rt1 gnmi port 9339
```

```sh
$C -X PUT -H 'Content-Type: application/json' -d '{"address":"10.50.0.2","port":9339}' \
   $B/v1/transactions/api/routing-table/rt1/gnmi_api
```

- The port defaults to 9339 (the IANA gNMI port). `delete routing-table rt1 gnmi` stops the listener.
- The address must be a specific unicast address (no wildcard). It must not be the REST address and port.
- Pin it to a management address, as for the REST API.

## Authentication

- TLS 1.3 only, with the hybrid post-quantum key exchange `X25519MLKEM768` and nothing else. gRPC needs HTTP/2: the server offers `h2` by ALPN.
- The client certificate is the REST client certificate: log in with `POST /v1/login` on the REST API, and present the certificate and its key to the gNMI listener. The CA is `rest-ca.crt` (see [The REST API](../api.md#enabling-the-api)). There is no login RPC.
- A call with no certificate, a revoked certificate, or a user that is no longer in the config is `UNAUTHENTICATED`. A password change revokes the certificate.
- `Set` is refused with `PERMISSION_DENIED` for a user whose role may not edit the config (`read-only`, `operator`). `Get` and `Subscribe` show secrets as `<hidden>`.

## Data

Two trees, told apart by the path `origin`. With no origin, a first element that names a state container selects the state tree, anything else is config.

| origin | Tree | Source |
|--------|------|--------|
| `nos-config` | the running config; the same tree and names as `/v1/config` and [RESTCONF](../restconf.md) ([`nos-config.yang`](../yang/nos-config.yang)) | `nos-configd` |
| `nos-state` | operational state ([`nos-state.yang`](../yang/nos-state.yang)) | the daemons |

| State container | Same data as | `ON_CHANGE` |
|-----------------|--------------|-------------|
| `interfaces` | `GET /v1/interfaces` | yes (link changes) |
| `bgp` | `GET /v1/bgp/summary` | yes (peer state) |
| `ospf` | `GET /v1/ospf/neighbors` | no |
| `qos` | `GET /v1/qos` | no |
| `macsec` | `GET /v1/macsec` | no |
| `vrrp` | `GET /v1/vrrp` | no |

- A value is the JSON of the daemon's reply, as the REST route returns it. Encodings: `JSON` and `JSON_IETF` (the same bytes). `PROTO`, `ASCII` and `BYTES` are `UNIMPLEMENTED`.
- A list entry is selected by its key: `/bgp/instance[name=r1]/neighbor[remote-address=10.0.0.2]/state`. Wildcards (`*`, `...`) are `INVALID_ARGUMENT`. Config names may be written with `-` or `_`.
- A daemon that is not running makes its container `UNAVAILABLE` (and absent from a `Get` of the whole state tree).

## Get

- `type` `CONFIG` reads the config tree, `STATE` and `OPERATIONAL` the state tree, `ALL` both. An empty path with no origin is both trees, as two notifications.
- A path with no data is `NOT_FOUND`.

## Subscribe

- `ONCE`: every value, then `sync_response`, then the stream ends. `POLL`: the same on every `Poll` message.
- `STREAM`: every value (unless `updates_only`), `sync_response`, then:
  - `SAMPLE`: the value every `sample_interval` (default 10 s, minimum 1 s; a smaller value is raised to 1 s). `suppress_redundant` skips an unchanged value.
  - `ON_CHANGE`: the value when it changed. Config paths follow every commit; `interfaces` and `bgp` follow the daemon's push stream. On a path with no source it is `INVALID_ARGUMENT`.
  - `TARGET_DEFINED`: `ON_CHANGE` where a source exists, else `SAMPLE`.
- `heartbeat_interval` is ignored.
- Limits: 64 subscriptions in one list, 256 open `Subscribe` calls per process (`RESOURCE_EXHAUSTED` beyond). A stream is authenticated when it opens.

## Set

- `delete`, then `replace`, then `update`, in one config transaction per request: all or nothing. The commit is validated like any other commit; a refusal is `INVALID_ARGUMENT` with the validation text and nothing changes.
- `update` merges objects; `replace` sets the value. Values are JSON (`JSON_IETF`, `JSON`, or a string, bool or number). The state tree and the root path are read-only.
- `Set` does not save the config. Use `POST /v1/config/save` or `save`.
- `union_replace` is `UNIMPLEMENTED`.

## Reference

| Field | CLI | REST path | Default | Validation | Effect | Check |
|-------|-----|-----------|---------|------------|--------|-------|
| gnmi | `set routing-table <t> gnmi address <ip> [port <n>]` / `delete … gnmi` | `routing-table/{t}/gnmi_api`, `{"address":"10.50.0.2","port":9339}` | unset; port 9339 | unicast address; port 1-65535 | Runs `nos-gnmid` on that address in this VRF | `show log nos-gnmid[<t>]` |

Design notes: [internals](../internals/gnmi.md).
