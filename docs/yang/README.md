# YANG module

`nos-config.yang` is the YANG 1.1 (RFC 7950) module of the config tree, generated from the `nos-proto` schema (#1174, part of #1173). It is the contract the RESTCONF facade (#1173) serves: `GET /restconf/yang/nos-config.yang` returns the module, from `nos-restd` (`rest/src/restconf.rs`, [restconf.md](../restconf.md)).

## How it is built

- `nos_proto::yang::render(describe)` walks the CLI's schema tree (`nos_proto::cli::root`, from `#[derive(Cli)]`), not a second reflection mechanism.
- Node names are the serde (JSON) keys; top-level nodes are the fields of `Config`; fields marked `#[cli(hidden)]` are skipped.
- Descriptions are the `summary` of each field's `#[cli(topic)]` help text in `nos-config` (single source).
- Type mapping table: module docs of `proto/src/yang/mod.rs`.

## What it does not say

- `garde` rules (length, range, pattern, cross-field and cross-collection checks) are not expressed; the daemon's commit validation stays authoritative.
- References (peer-group, policy, routing-table) are plain `string`: the schema does not name their targets, so there is no `leafref`.
- Enums with payloads are a `container` with a `choice` (serde's externally tagged shape); a unit variant inside such an enum is a `leaf` of type `empty`.
- On RESTCONF that unit variant is `{"X":[null]}` (RFC 7951 `empty`), in reads and writes; on `/v1` and in the store it stays serde's bare string `"X"` (#1300).

## Changing the schema

- Run `make docs-fix` to regenerate `nos-config.yang`.
- Set `YANG_REVISION` in `proto/src/yang/mod.rs` to the real date of the change (`date +%F`), then set `RECORDED_HASH` in `config/tests/it/yang_snapshot.rs` to the hash the test prints. The revision is a date, never a counter, and never later than today.
- Change it only when the generated module differs apart from the revision line: schema shape or a topic's one-line summary. A long help text or a doc comment never reaches the file. A second change on the same day keeps the date. After a rebase, or when the value is later than today, write today's date.
- There is no date test: review checks the date.
- `cargo test -p nos-config --test it yang_snapshot` fails on a stale file or an unrecorded change.
- `make yang-check` compiles the module and validates the default instance with `yanglint` (#1175, see `docs/architecture/development.md`).
