# nos-cli — Interactive Shell

The main user-facing entry point of NOS. A small REPL (binary name `nos`) built on `reedline`.

## What lives here vs nos-proto / nos-config

`nos-cli` depends only on `nos-proto` for wire types — it does **not** depend on `nos-config` internals, matching the rule in the root `CLAUDE.md` that client components never depend on the config daemon directly. It dials each daemon's Unix socket the same way any future component client would; every `*_client.rs` is a thin one-shot IPC call (`nos_pki::connect`/`connect_role`) against a daemon resolved through the watchdog broker.

## Login

`main.rs::login` reads the watchdog's public `ca.crt` (`/run/nos/pki/ca.crt`; `--pki-ca` only with the `dev-args` feature, #1214), prompts `login:`/`password:` (no echo, `rpassword`), sends `WatchdogRequest::Login` with a fresh CSR (`watchdog_client::login`; 3 attempts, then exit 1). The certificate lives in memory only (`nos_pki::Identity::set_certificate`); `keep_certificate_fresh` renews it at half-life via `RenewCert`. It **fails closed**: no reachable watchdog, no shell. `nos-cli` never sees password hashes: `set user <name> password <clear>` edits the users, `show config` prints `<hidden>` (a `#[cli(secret)]` field) and `diff` `<hidden>`/`<changed>`; the `admin` keystore section is left out of `show config` and printed by `show config admin`. Flow: `docs/architecture/auth.md`.

**SSH login-shell mode (#991).** When `NOS_LOGIN_TICKET` is set, `main` decodes it into a `Zeroizing` buffer and `login::redeem_ticket` trades it (`watchdog_client::redeem`) before any prompt. `Denied` falls back to the prompt; any other error fails closed. The ticket is never printed and the variable is not unset (no `unsafe` in this crate). `nos -c <cmd>` is refused (exit 2) in every mode. Docs: `docs/cli.md`.

## Rules

- `main.rs` is interactive glue only (`--watchdog-socket`/`--pki-ca` only with `dev-args`). Everything else is in a pure, testable module: `command.rs` (no I/O, no mode), `session.rs` (`resolve`), `config_grammar.rs` (generated from the schema's CLI tree, knows no object or field by name; `tests/it/config_grammar.rs` pins it).
- `editor.rs` (the `edit source` buffer, #1000) never gets a command line, `:` prompt, file or exec binding; a test pins no `fs`/`process` use.
- Every show/shell command is one `cmd!` row in `spec.rs` (`COMMAND_SPECS`), so the parser can't accept a command without its doc; `walk` is the one matcher for parse and Tab.
- Every table and unit goes through `table.rs`: no `{:<N}` columns or `{:?}` (#1406). `render_config`/`render_transaction` are one call into `nos_proto::cli::render`, so a field can't be missing (`tests/it/render.rs`).
- Every output goes through `sanitize` (`sanitize_line` for one-line values; a source-scan test enforces it). `render_diff` is the only ANSI emitter.
- A new view is an annotation in proto, `actions::emit` and a golden (`view.rs`, #1422); `pipe.rs::split` is the one place that knows the pipe grammar.
- `handle_action` takes the exit question as `fn(&str) -> LeaveChoice`, so `tests/it/actions.rs` drives every action against fake daemons (`tests/it/common/`). `tests/actions_unhappy.rs` is its own binary because one test sets `EDITOR`.

## Commands

- Config commands (`edit`/`set`/`delete`) are not declared in this crate: every schema object and field is reachable, absolute or relative to the `edit` position, in the canonical `#[cli(words)]` spelling (`bgp instance`) or the REST segment (`bgp-instance`); `set`/a deep `edit` creates any missing object with its `Default`, like REST's `PUT`.
- Matching is exact-token only.
- Delete forms: `delete <field>` is relative-only (no qualified form); `edit eth0.100` cascade-creates the parent interface; OSPF profile names are unique across the whole config.
- Full row table (every `show`, `edit`, `set`, `delete`): `docs/internals/cli.md` "Command table".

## Help, `?`, Tab

- `help`, `?` and Tab read the same two sources (`cmd!` rows filtered by `spec::availability_matches`, and the schema tree through `config_grammar`), so they always agree.
- Help text is authored in `nos-config`'s `docs.rs` (`Request::Describe`), never here; only `spec::Doc::Local` mechanics are local. Each topic is fetched lazily, at most once per session, cached in `DocCache` (unreachable `nos-configd`: a placeholder).
- `?` is a keybinding (`main.rs::keybindings()`), not a command; `HelpMenu` is read-only. Menu mechanics: `docs/internals/cli.md` "Help, `?` and Tab mechanics".

## Mode and connection

- `Mode` is client-side UI state only; transactions live in `nos-configd`, so an abnormal exit never loses one.
- Each command dials the daemon fresh. Two long-lived exceptions: `show log --follow` (foreground, not reconnected) and the hostname subscription task (`Request::Subscribe`, retry every 1s, repaints the prompt).
- `nos-configd` is resolved once through the broker (`/run/nos/watchdog.sock`, `--watchdog-socket` in a `dev-args` build); unreachable, it warns and falls back to `/run/nos/config.sock`. Other daemons are resolved per command.

Details: [CLI guide, command table and internals](../docs/internals/cli.md#command-table-developer-reference).

**Escape surface (#1215).** `nos` is a login shell: a new command must not take a path, spawn a process or read env (only `NOS_LOGIN_TICKET`, `NO_COLOR`). Guards: `tests/it/escape_surface.rs` (source scan), `cli/clippy.toml` (`disallowed-methods`, repeats the root thresholds: keep in sync), the `cli_parser`/`cli_format` fuzz targets (`nos-proto/arbitrary` is fuzz-only, `make no-arbitrary`). `docs/internals/cli.md` "Escape surface".

Every input of the binary (flags, env, hidden `-c`, commands), who uses it (operator, e2e phase, tests) and its `dev-args` status: `docs/internals/cli.md` "Input inventory of `nos`". Update it when an input is added or removed.
