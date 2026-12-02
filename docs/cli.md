# The CLI (`nos`)

`nos` is the interactive shell. It is the main way people configure and inspect a NOS router. This page explains how to use it; the commands for each protocol are covered on the per-protocol pages.

- [Starting the shell and logging in](#starting-the-shell-and-logging-in)
- [The two modes](#the-two-modes)
- [A first configuration session](#a-first-configuration-session)
- [How configuration commands are built](#how-configuration-commands-are-built)
- [Navigating: `edit`, `up`, `top`](#navigating-edit-up-top)
- [Transaction commands](#transaction-commands)
- [Leaving the shell, and coming back](#leaving-the-shell-and-coming-back)
- [Getting help: `help`, `?` and Tab](#getting-help-help--and-tab)
- [Operational commands](#operational-commands)
- [Errors](#errors)

## Starting the shell and logging in

On a router started with `docker compose` from this repository:

```sh
docker compose run --rm cli          # the shell in its own container, sharing the router's /run/nos
docker exec -it nos-watchdog nos     # or: run it inside the router's own container
```

`nos` takes no options and always uses `/run/nos/watchdog.sock` and `/run/nos/pki/ca.crt`. A developer build (`cargo run -p nos-cli --features dev-args -- --watchdog-socket <path> --pki-ca <path>`, or the lab image from `make docker-build`) adds those two flags for relocated files; a release `nos` rejects them (exit 2).

The shell first asks for a user name and password:

```
login: e2e
password:
NOS interactive shell. Type 'help' for available commands, or press '?' at any point while typing.
edge-1>
```

The password is not echoed. After three wrong passwords the shell exits:

```
login incorrect
login: e2e
password:
login incorrect
Error: too many failed login attempts
```

If the router's login service cannot be reached, the shell refuses to start: nothing works without a login. On a freshly installed router the only user is `admin`, password `admin`. See [Concepts: Users and logging in](concepts.md#users-and-logging-in).

**Roles.** Short view; the full rules are in [Users, roles and AAA](protocols/aaa.md#local-users-and-roles). `set user <name> role admin|operator|read-only` (default `admin`). A `read-only` or `operator` user sees the config with every secret as `<hidden>`, may open a transaction and change its own password (`set user <self> password ...`), and gets `forbidden: role ... may not do that` on any other edit, `commit` of other changes and `save`. A role change applies on the next command; the user's certificates are revoked by the change (as for a password change), so the shell needs a new login.

### Using `nos` as an SSH login shell

- When `NOS_LOGIN_TICKET` is set (PAM puts it in the session environment of an ssh login), `nos` redeems that PAM login ticket for a certificate: no `login:`/`password:` prompt. Without the variable nothing changes.
- Ticket absent, malformed, expired, already used or refused: it prints `session ticket not accepted; please log in` (never the ticket or the reason) and shows the normal prompt. Watchdog unreachable: it exits (fail closed).
- `nos -c <cmd>` (what `ssh host cmd` runs) is refused in every mode with exit status 2; use the REST API for scripted access. Only interactive sessions are supported.
- A renewal that is denied later (user deleted, password changed, certificate cap) behaves as in a normal session: commands start failing; there is no re-prompt.
- `nos` does not unset the variable (the kernel's `/proc/<pid>/environ` would still show it); see [auth](architecture/auth.md#login-ticket-990).

### Escape surface and terminal output

- No command runs a program or takes a path; `nos -c <cmd>` is refused and the shell reads almost no environment variables.
- Every string a daemon or peer supplies is sanitised before it prints, so an escape sequence cannot reach your terminal.
- The guards and the full rules are in [`nos` internals](internals/cli.md#escape-surface).

### Tables and units in `show` output (#1406)

- `cli/src/table.rs` is the one place that lays out a table: header row, a dash rule under each column (as wide as the column), then the rows; two-space gaps, no trailing spaces.
- Column widths come from the rows of that call, so a paged walk renders each page as its own table, header, rule and widths included.
- Every cell goes through `sanitize_line`: a daemon string with `\n` cannot add a row. No rows renders nothing (the caller prints its empty state).
- Build one with `table(&[Col::left("Name"), Col::right("Cost")], &rows)`; a column that only sometimes exists (STP `Flags`) is added to `cols` when needed.
- Units are decimal: `human_duration` (`45s`, `3m05s`, `1h02m`, `3d00h00m`), `human_bytes` (`512 B`, `1.5 KB`, `840.3 MB`, base 1000), `human_count` (`1.2M`), `human_us` (`250us`, `3.3ms`, `1.5s`).
- Output words for enums are explicit `match`es (no `{:?}`), so a new variant fails to compile; a unit test forbids `{:?}` in `format.rs`.

### Errors and empty states in `show` (#1414)

- Errors go to stderr: `<daemon or object> is not running`, `<kind> '<name>' not found`, `error: ...` (reserved for IPC failures). A valid result, even an empty one, goes to stdout, so `| json` or a filter sees an empty stdout only on error.
- Empty state is `no <what>`, or `<scope>: no <what>` (`bgp instance r1: no peers`, `ospf instance o1: no LSAs`), with no trailing verb. `no route matches <addr>` is a valid empty result (stdout).
- Texts come from `format::not_running`, `not_found` and `none` (names are sanitized); daemons are resolved by `actions::resolve_service`. A source-scan test pins that `actions.rs` writes none of them inline.

### `| json` on `show` commands (#1415)

- `show <command> | json` prints the reply as pretty JSON instead of text; the line is split at its first `|` (`cli/src/pipe.rs`), and the word after it must be `json`. `show log` is never split (`match <text>` takes the rest of the line); a non-`show` line is untouched.
- Supported: `show bfd sessions`, `show route [<table> [<addr>|summary|protocol <p>|prefix <cidr> [longer]]]`, `show bgp routes`. Any other `show` line is refused with `error: this command has no JSON output` before any IPC; a view-driven command gains it when it prints through `emit` (set its arm in `Resolved::json_capable`).
- Keys keep the declaration order of the REST body (the reply is serialized directly). An empty list is `[]`; `show route <table> <addr>` with no match is `null`.
- `show route <table>` and `show bgp routes` stream one array, one element per line, a page at a time. `show bgp routes` prints one object keyed by instance name, each value such an array. If a walk fails midway the closing bracket is never written and the error goes to stderr, so a consumer gets invalid JSON, never silently truncated data.
- DEL and U+0080-U+009F (a CSI on some terminals) are written as `\u00XX`: the JSON stays valid and lossless, and a daemon-supplied string cannot inject terminal escapes.
- `show config [<path>] | display set` and `show this | display set` (#1462) print flat, absolute `set` lines instead of the indented tree: paste them from the top of the config. A secret is a `# ... <hidden>` comment; a policy's source is an `edit` block of `set source line <n> <text>` closed by `top`. Any other command (incl. `show config admin`) is refused with `error: this command has no display set output`. CLI-only: REST returns the JSON `Config`.
- Tab offers `|` after a supported command, then `json`; `?` explains it (`Topic::PipeJson`).

### `| jq <expression>` on `show` commands (#1507, #1420)

- `show <command> | jq <expression>` runs a small jq subset (`cli/src/jq.rs`, no dependency) over the `| json` data on every `| json` command; the expression may be wrapped in single quotes. A bad expression is refused before any IPC.
- Grammar: `.a.b`, `.a[2]`, `.[]`, `.\"key\"`, `|`, `select(path)`, `select(path == != < <= > >= literal)`, `length`, `{key: path, ...}`. No `and`/`or`, `,`, `[...]`, negative indices or variables.
- Each result prints as compact JSON on its own line; strings stay quoted (`"up"`), escaped like `| json`. Example: `show bfd sessions | jq '.[] | select(.state == "up") | .peer'`.
- A missing key or out-of-range index is `null`; indexing a scalar, `.[]` on a scalar or `null`, and `length` of a number are errors on stderr. Comparing different kinds is false (`!=` true), unlike jq's total order.
- Limits: 512 bytes, 16 pipe stages, 100000 results per run.
- `show route <table>` and `show bgp routes` stream (#1508): the program must start with `.[]` (the rest runs per row, one page in memory, results print at once) or be a bare `length` (counts rows without storing them); anything else is refused before any IPC with `error: this filter needs the whole reply; start with .[]`. The first per-row error goes to stderr and stops further output. `show bgp routes | jq` flattens every instance's rows into one stream (`| json` keeps the per-instance object). `show route <table> <addr>` is a single value: the full language applies.
- Tab offers `jq` next to `json`; `?` explains it (`Topic::PipeJq`).

## The two modes

The shell is always in one of two modes, and the prompt shows which.

In **operational mode** the prompt is just the hostname, such as `edge-1>`. Here you look at the router with `show …`, act on live sessions with `clear …`, write the running config to disk with `save`, and enter configuration mode with `configure`.

In **configuration mode** the prompt adds the transaction name and your position in the config tree, such as `edge-1(doc2)>` or `edge-1(doc2/bgp-instance:r1)>`. Here you change the transaction with `edit`, `set` and `delete`, inspect it with `show this` and `diff`, and finish with `commit` or `discard`. A commit can print `warning:` lines after `committed`; they are advice, the commit went through. The `show` commands still work; `save` and `configure` do not.

`edge-1` is the router's `hostname`, so the prompt changes when a commit changes it.

Commands that belong to the other mode are refused:

```
lab-1> set hostname x
error: not in configuration mode — use 'configure <name>' first
```

## A first configuration session

This session changes the hostname and adds a static route to an existing static routing instance `s1`, which feeds routing table `rt1`:

```
edge-1> configure doc2
edge-1(doc2)> set hostname lab-1
edge-1(doc2)> edit static-routing-instance s1
edge-1(doc2/static-routing-instance:s1)> set route 198.51.100.0/24 gateway 10.50.0.3
edge-1(doc2/static-routing-instance:s1)> show this
static-routing-instance s1
  route 192.0.2.0/24: gateway 10.50.0.3
  route 198.51.100.0/24: gateway 10.50.0.3
edge-1(doc2/static-routing-instance:s1)> top
edge-1(doc2)> diff
- hostname: edge-1
+ hostname: lab-1
  static-routing-instance s1:
+   route 198.51.100.0/24:
+     gateway: 10.50.0.3
edge-1(doc2)> commit
transaction 'doc2' committed
lab-1> show route rt1 198.51.100.7
198.51.100.0/24
  * via 10.50.0.3 [static]
lab-1> save
configuration saved
```

Step by step:

1. `configure doc2` opens a transaction named `doc2`, starting as a copy of the running config.
2. `set` and `edit` change the transaction only. The router is not affected yet.
3. `show this` and `diff` let you check the result before it goes live.
4. `commit` validates the transaction and makes it the running config. The prompt now shows the new hostname, and the route is live straight away.
5. `save` writes the running config to disk so it survives a restart. A commit does not do this: it prints `committed (not saved)`, and the prompt shows a `*` after the hostname (`edge-1*>`) until you `save`. The `*` follows the daemon live, also while the prompt is idle (the config subscription pushes `Event::SaveStatus`). It also appears for changes the system makes itself (a password hash upgrade, the generated ssh host key) and for commits made over REST.

## How configuration commands are built

Three verbs change configuration:

- `edit <object>` creates the object if it does not exist, and moves into it (see [Navigating](#navigating-edit-up-top)).
- `set <object> <field> <value>` sets a field, or adds an element to a list such as an address or a route. An object on the way that does not exist yet is created with its defaults, like `edit` would.
- `delete <object> [<field>]` removes an object, a list element or a field. A removed field goes back to its default.

A fourth verb, `move`, re-orders a list element (see [Ordering list elements](#ordering-list-elements-first-last-before-after-move)).

Every `set`/`delete` command has two spellings:

- the **absolute** form names the whole path from the top of the tree, and works from anywhere in configuration mode:
  `set bgp instance r1 peer-group pg1 hold-time 30`
- the **relative** form leaves out the path you have already navigated into:
  `set hold-time 30` (while at `edge-1(doc3/bgp-instance:r1/peer-group:pg1)>`)

The two are exactly equivalent. Use absolute forms in scripts and runbooks, since they don't depend on where the shell is; relative forms are shorter when typing.

Tokens must match exactly. There are no abbreviations and no case folding: `sh conf` or `SHOW CONFIG` is an unknown command. Values are checked for their type when you type them (a number, an address, one of a field's options); everything else is checked at commit.

Every object and field also accepts its REST API spelling, so `set bgp-instance r1 asn 65001` is the same command as `set bgp instance r1 asn 65001`. `help`, `?` and Tab always show the shell spelling. The prompt shows your position in the REST spelling: `edge-1(doc3/bgp-instance:r1/peer-group:pg1)>`.

Interfaces have one naming rule of their own: `<interface>.<tag>` names a VLAN subinterface, for example `edit interface eth0.100`. A plain `eth0` in an address or routing-table command means its untagged subinterface, `eth0.0`. Interface-level settings such as `mtu` and `switching-profile` apply to `eth0` itself.

## Ordering list elements: `first`, `last`, `before`, `after`, `move`

Most lists are unordered, but where order matters (the first match wins) you place an element yourself:

- **Insert at a place:** end a `set` on a list element with a position word. `set bgp instance r1 peer-group pg3 first` creates `pg3` at the top of the list; `set ... peer-group pg3 after pg1` puts it right after `pg1`.
- **Move an existing element:** `move bgp instance r1 peer-group pg3 before pg1`. The element is not changed, only its place. `set` with a position on an existing element does the same.
- **Position words:** `first`, `last`, `before <key>`, `after <key>`. The key names a sibling in the same list; an unknown sibling is an error and nothing changes.
- **Relative forms work:** inside `edit bgp instance r1`, `move peer-group pg3 first`. Inside the element itself, `set first` moves it.
- **No position word:** a new element is appended, and `set` on an existing element keeps its place.
- **Tab and `?`** offer the position words once you are on an element, and the sibling keys after `before`/`after`.
- **A position is not a field.** `edit`, `delete`, and `set` on a plain field take no position word; a line like `set hostname first` just sets the hostname to `first`.
- **Order shows in `diff`:** a reorder is reported as `<list> order` with the old and new key order, so it is committed and reaches daemons like any other change. Only lists nested inside an element report it.

## Access lists

An access list (`acl`) is an ordered list of permit and deny rules; the first match decides. Attach it with `set interface eth0 acl in EDGE` (or `acl out`; also on a subinterface and a port aggregate).
`show acl` lists the lists with their counters, and `clear acl counters` resets them.
Every keyword, the attach rules, flowspec, logging and the limits are in [Access lists](protocols/acl.md).

## Navigating: `edit`, `up`, `top`

`edit` moves you into an object; the prompt shows the path:

```
lab-1(doc3)> edit bgp instance r1
lab-1(doc3/bgp-instance:r1)> edit peer-group pg1
lab-1(doc3/bgp-instance:r1/peer-group:pg1)> set keepalive-interval 10
lab-1(doc3/bgp-instance:r1/peer-group:pg1)> show this
peer-group pg1: remote-as 65002, source-address unset, address-family [ipv4], hold-time 30, keepalive-interval 10, connect-retry-time 3, auth none, next-hop default (self, eBGP), import-policy default (deny-all), export-policy default (deny-all)
lab-1(doc3/bgp-instance:r1/peer-group:pg1)> up
lab-1(doc3/bgp-instance:r1)> up
lab-1(doc3)>
```

`up` goes back one level and `top` goes straight back to the top of the transaction. `show this` shows the object you are in, or the whole transaction when you are at the top. `delete` on its own deletes the object you are in and moves you to its parent.

Most objects are a single level deep. Three have objects nested inside them. A BGP instance contains peer-groups (`edit peer-group <group>`). An OSPF or OSPFv3 instance contains areas (`edit area <area-id>`), and each area contains interface profiles (`edit profile <name>`). A physical interface contains VLAN subinterfaces, which you reach as `edit interface <name>.<tag>`.

## Transaction commands

`configure <name>` opens the transaction `<name>`, or resumes it if it already exists; the shell then prints `resuming transaction '<name>'`. A new transaction starts as a copy of the running config. Add `from blank` to start it empty instead (`from current` is the default).

In the transaction, `show this` shows your current object or the whole transaction, labelled `(uncommitted changes)` once you have edited it. `diff` shows what a commit would change: `-` for removed lines, `+` for added ones, with the enclosing section names for context.

`commit` validates the transaction and applies it. If another transaction committed first, your changes are merged with theirs (a conflict on the same key refuses the commit): see [Concepts](concepts.md#working-with-transactions). If it succeeds, you are back in operational mode. If it fails, the errors are printed and you stay in the transaction. `discard` (or `abort`) deletes the transaction without touching the running config.

To undo commits, `show configuration history` lists the last 20 running configs a commit replaced (newest first: index, UTC time, `commit` or `rollback`, user) and `show configuration diff <n> [<m>]` prints what changed from history `n` to `m` (`m` defaults to 0, the running config, so `diff 1` is what the latest commit changed; `no changes` when equal; two reads, so a commit in between shifts the indexes), and `rollback <n>` (configuration mode) restores the config as it was `n` commits ago (admin role only). `rollback 1` undoes the latest commit; `rollback 0` does nothing; an `n` beyond the list is an error. A rollback is a normal commit: validated (one that would leave no user is refused), applied by every daemon, and a new history entry, so it can be rolled back too. It is not saved until `save`.

`commit confirmed [<minutes>]` (default 10, 30 seconds to 24 hours) commits and rolls the change back by itself unless an administrator runs `commit` (which also commits any new edits) or `commit confirm` in time; `commit cancel` rolls it back now. Use it for changes that may lock you out (`rest-api`, ACLs, interfaces). Only one can be pending; other commits and `rollback` are refused meanwhile. A pending one does not survive a `nos-configd` restart (the saved config loads).

Back in operational mode, `save` writes the running config to `/var/lib/nos/configd/config.yaml` so it survives a restart.

A failed commit leaves everything as it was, so you can fix the problem and commit again:

```
lab-1(doc3)> set routing-table rt1 bgp-instance nope
lab-1(doc3)> commit
error: nos-configd reported an error: validation failed:
routing_tables[0].bgp_instance: referenced bgp instance does not exist
 (transaction left open — fix and retry)
lab-1(doc3)> diff
  bgp instance r1:
    peer-group pg1:
-     hold-time: default (90s)
+     hold-time: 30
-     keepalive-interval: default (hold-time / 3)
+     keepalive-interval: 10
  routing-table rt1:
-   bgp-instance: r1
+   bgp-instance: nope
lab-1(doc3)> discard
transaction 'doc3' discarded
```

## Editing a policy source

`edit source`, inside a policy-definition, opens its RPL source in the built-in editor in every session (ssh login shell included). `$EDITOR`/`$VISUAL` are not used.

- On save, the source is compiled against the transaction and applied only if it compiles; otherwise it is discarded.
- The editor reads and writes only its in-memory buffer: no file, shell or command line, so `:!sh` is just text. It needs a terminal; without one it prints an error and applies nothing (use `set source line <n> <text>`).
- Pasted control characters are stripped; the buffer is capped at 64 KiB.

| Key | Action |
|-----|--------|
| Arrows, Home, End, PgUp, PgDn, Ctrl-Home, Ctrl-End | move |
| Enter | new line (keeps the indent) |
| Tab | four spaces |
| Backspace, Delete | erase |
| Ctrl-K | delete the line |
| Ctrl-S or Ctrl-X | save and apply |
| Ctrl-Q | cancel (press twice when there are unsaved changes) |

## Leaving the shell, and coming back

`exit`, `quit` and `end` all do the same thing:

- In operational mode they leave the shell.
- In configuration mode they return to operational mode. If the transaction has uncommitted changes, the shell asks first:

```
lab-1(shared)> exit
Transaction 'shared' has uncommitted changes. [c]ommit / [d]iscard / [l]eave open (default): l
transaction 'shared' left open on the daemon — resume with 'configure shared'
```

Transactions are kept by the router, not by the shell. Ctrl-C, a closed terminal or a dropped connection therefore never loses one: it stays open. Log in again and `configure <same name>` to carry on:

```
lab-1> configure doc4
resuming transaction 'doc4'
lab-1(doc4)> show this
transaction 'doc4' (uncommitted changes):
hostname: draft
…
```

## Getting help: `help`, `?` and Tab

- **`help`** lists every command valid right now (in this mode, at this position in the tree), each with a one-line summary:
  ```
  lab-1> help
  Available commands:
    show config                                   Show the daemon's current running configuration.
    show config <path>                            Show the running configuration of one object.
    show route <table>                            Show every route in a routing table, best to worst per prefix.
    show route <table> <address>                  Look up the best route(s) for one destination address.
    show route                                    List every routing table with its prefix counts.
    show route <table> summary                    Show a routing table's prefix and per-source route counts.
    show route <table> protocol <source>          Show the routes of one source in a routing table.
    show route <table> prefix <cidr> [longer]     Show one prefix, or it and every longer prefix.
    …
    configure <name>                              Open or resume a named, server-held in-progress configuration.
    configure <name> from blank                   Open or resume a named, server-held in-progress configuration.
  ```
  In configuration mode the list goes on with every `edit`, `set` and `delete` you can type from where you are, object by object, in the order of the config tree.
- **`?`**, pressed at any point while typing, shows what can come next after what you have typed so far, with its syntax and summary. It does not submit the line. Press it a second time for the full description. Press Enter to close the list without running anything.
- **Tab** completes keywords, a field's options (such as `next-hop self|unchanged`) and, where a command names an existing object (BGP instance, peer-group, routing table, interface, and so on), the names in your transaction.

The descriptions come from the router itself, so they always match the version you are running. Configuration commands are generated from the router's configuration schema, so every configuration field is always listed, documented and completed.

## Operational commands

These work in both modes. Only `clear` acts on anything, and it never changes configuration. The REST equivalent of each is in [CLI ↔ API mapping](cli-api-mapping.md#operational-commands). The complete command list, generated from the shell's command table, is [generated/cli-commands.md](generated/cli-commands.md).

- `show config`: the whole running config, and `show this` the object you are in. Both are written in the same words you type to set things, indented under their parent, so any line can be copied back after `set`. Only what is configured appears: a field left at its default is not shown, and an empty config prints `nothing configured`. Secrets (a user's password) show as `<hidden>`. The admin keystore is left out of `show config`: `show config admin` prints it, with every secret as `<hidden>`. The output is generated from the same schema as `edit`/`set`/`delete`, so a field you can set always shows.
- `show config <path>` (any mode): the running config scoped to one object, named with the words `edit` accepts (`show config bgp instance b1`, aliases and REST spellings too), always from the root, and Tab completes it. Same header-and-children output as `show this` at that position. A path that names no existing object (unknown word, missing list element, scalar field) prints `error: no such object: <words>`; it never creates anything.
  ```
  ospf instance o1
    router-id 1.1.1.1
    area 0.0.0.0
      profile p1
        hello-interval 5
        cost 10
        crypto-key 1 hmac-sha256 <admin-key-label> current
  routing-table rt1
    ospfv3-instance o3
  ```
- `show route <table>`: every prefix in a routing table, with every candidate route best first; `*` marks the selected one, `>` the one in the FIB. A header (table, VRF, kernel table, codes) and the VPN label print once, then per prefix a line per candidate: `*> via 10.0.0.3 dev eth0 [ospf/110] metric 30, 01:02:03` (source/preference, metric when known, age `hh:mm:ss`, `backup` suffix). `show route <table> <address>` looks up the longest-prefix match for one address. `protocol <source>` keeps the prefixes with a candidate of that source (and only those candidates); `prefix <cidr>` is an exact match, `longer` adds every prefix it covers. `show route` lists every configured table (one `nos-ribd` query each; a table that is down is a trailing `not running` line); `summary` prints the VRF, kernel table and counts per family and source.
- `show interface [<name>]`: the detail of one interface, or of every interface (blank-line separated). A header line gives the link state, `eth0 is up, oper up (last change 2d03h00m ago)`, `eth0 is administratively down, oper down (admin-down)` or `eth0 is up, oper down (no-carrier)`; then speed, MTU, addresses, link-local address (the interface's own, else the first subinterface that has one), routing table and a subinterfaces sub-table. `last change` is the age since `nos-interfaced` last saw an admin or carrier transition, else since it first saw the link (a lower bound after a restart); it counts no flaps. Under the `noop` driver nothing is observed and the header prints `-`.
- `show interface brief`: one table row per interface, tagged subinterface (`eth0.10`) and port aggregate: `Interface  Admin  Oper  Speed  MTU  VRF  Member  Addresses`, the down reason as a suffix on `Oper` (`down (no-carrier)`). An interface literally named `brief` is only reachable over REST.
- `show lacp [<name>] counters` prints the per-member-port frame counters (LACPDUs rx/tx, illegal, unsupported-version, Marker).
- `show port-aggregate [<name>]` and `show lacp [<name>] [detail]`: LACP negotiation state as an aggregate table and a member-port table; `detail` prints every field as `key value` lines.
- `show port-aggregate [<name>]` also prints the kernel device (`Device`), `Speed`, `Link-local` when observed, and a per-member `Steering` table (conversations, redirected, dropped packets) when steering is installed; `show aaa users` is a `User  Uid` table (#1413).
- `show version`: a `Version`/`Revision` block (`Version   0.1.0`, `Revision  abc1234`); the revision is `unknown` outside `make docker-build`. Answered by the shell itself, in any mode.
- `clear acl [<name>] counters`: reinstalls the ACL (all, or the named one) on its idle chain and switches, so the kernel counters restart at 0 with no moment unfiltered. Replies with the number of attachments cleared; an unattached ACL says its counters are 0, an unknown name is an error. Flowspec counters are not touched.
- `show acl [<name>]`: where each ACL is attached, and per rule the packets and bytes it matched (summed over all its filters and devices), then the default action's. Use it to see what a deny hits or whether a rule is ever reached. Counters reset whenever the ACL is edited (including `move`) or `nos-acld` restarts, since each change installs a new chain, and on `clear acl [<name>] counters`. Each ACL is a block (name, default action and counters, levels, filters) with an `Attached` sub-table and a `Rules` sub-table (a rule the optimiser dropped shows `shadowed`/`trailing` in `Dropped`). Without a name, a `flowspec rules:` table follows (instance, vrf, flow, actions, state, counters); `state` is `-` when installed, else the reason.
- `show lldp neighbors [interface <if>]`: every LLDP neighbour heard, on every interface (or only on `<if>`, filtered client-side, `no lldp neighbors on '<if>'` when none); `show lldp neighbors detail` adds its VLANs, link aggregation, maximum frame size and MAC/PHY fields. `show lldp statistics`: frames sent, received, in error and discarded, TLVs skipped, ageouts and table-full drops, per LLDP-enabled interface.
- `show spanning-tree domain <bd>`: one Rapid-PVST+ tree (bridge id with the VLAN, root, every member port's role and state, `Compat` and `PVID-inconsistent` marks).
- `show spanning-tree instance <id>` and `show spanning-tree mst-config`: one MST instance (0 is the CIST) with its VLANs, root and ports (a guard-held port is flagged `Root-inconsistent`/`Loop-inconsistent`), and the MST region name, revision, digest and VLAN map.
- `show spanning-tree [instance <id> | domain <bd>] detail`: the same tables plus topology changes (count, age, port) and, per port, the operational edge/point-to-point status and the RFC 4318 counters.
- `show spanning-tree`: this bridge's id, the root bridge, root port and path cost, the timers, and every spanning-tree port with its role, state, cost, priority and designated bridge/port.
- `show bfd reflector`: the Seamless BFD reflector's discriminators and counters (received, replied, dropped per reason, including `authenticated` and `auth-failed`); "off" while no `sbfd reflector discriminator` is set.
- `show bfd sessions [<peer>]`: every BFD session `nos-bfdd` holds (a wide table: routing table, peer, local, interface, state, diagnostic, discriminators, transmit interval, detection time, then the rarer kind, auth, echo and pdu columns; state and diagnostic are the raw names, `Up`, `NoDiagnostic`), or only those to one peer address. `show bfd sessions [<peer>] detail` (`detail` last) prints one block per session instead: every field, including uptime since the last Up, time since the last change, down count, tx/rx Control packets (rx = accepted after authentication), the peer's remote min-rx/min-tx/multiplier and the owning clients; counters restart with the session. The table also gains an `Uptime` column.
- `show bgp summary [instance <name>]` (old name `show bgp brief`): a table of the BGP peers of every instance (or one) under a `bgp instance <n>, router-id <id>, AS <asn>` line, with state, status, remote AS, uptime, hold time, keepalive and total messages received/sent (`MsgRcvd`/`MsgSent`); the per-type message counts, last NOTIFICATION sent/received (code, subcode, seconds ago), last reset reason and flap count are in the detail view and `| json` (#1441), as are TCP-AO and graceful restart state in `| json`. `show bgp neighbor [<ip>] [instance <name>]` prints one block per peer instead (every field of the reply: timers, message counters by type, advertised/received/accepted prefixes, last notifications, negotiated capabilities, local endpoint, BFD state, TCP-AO and graceful restart when present); an unknown `<ip>` prints `error: no bgp neighbor <ip>`, an unknown instance `bgp instance '<n>' not found`. `show bgp evpn` lists received EVPN routes, `show bgp flowspec [family <f> | vrf <table>]` the received Flowspec rules (`family vpnv4-flowspec` and `vrf <table>` for the VPN Flowspec rules, #1084) (all three, with `show bgp vpnv4|vpnv6`, fetched page by page over one connection and printed as they arrive, #723) (the selected copy ends with `dataplane: installed`, `unsupported (<why>)`, `not-attached` or `unknown`, from `nos-acld`), `show bgp rpki` the RPKI cache sessions, `show bgp routes` the unicast routes with their RPKI validation state, `show bgp vpnv4|vpnv6 [rd <rd>]` the received VPN routes (`>` on the best path of each RD and prefix).
- `show ospf neigh` and `show ospf database`, and their `ospfv3` counterparts: neighbours and their state, and the LSA headers in each LSDB. `show ospf` (or `show ospf instance`) and `show ospfv3` give each instance's router ID, ABR/ASBR role, SPF counters and areas.
- `show multicast-snooping [<domain>]`: the multicast groups a snooping bridge learned (#1577): per domain a header (bridge, multicast-router ports), then `Group, Vlan, Port, Mode, Sources, Expires` per group and port. Without a domain, every domain with `igmp-snooping` or `mld-snooping`, in config order. A domain with snooping off prints `multicast snooping is off`. `Port` is the kernel device name, `<bridge> (host)` for a group the bridge itself joined; `Mode`/`Sources` are filled for IGMPv3/MLDv2 only. Text only (use `GET /v1/multicast-snooping` for JSON).
- `show fdb [<domain>] [mac <mac>]`: with a domain, its MAC table and flood list. Without one, a single table of every domain that has a `vni` (`Domain, Mac, Source, Interface, Age, Vtep, Esi`). `mac <mac>` keeps only that MAC (lower-case or upper-case `aa:bb:cc:dd:ee:ff`) and adds a second table of the IP bindings that resolve to it; no match prints `no fdb entry for <mac>`. A domain named `mac` is reached as `show fdb mac mac <mac>`.
- `show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]`: the router's log, all sources or just one (see [Concepts: Logs](concepts.md#logs)). It prints the last 200 entries; `last <n>` changes that (`last 0` is refused). `level <l>` keeps entries at that severity or above (`trace`, `debug`, `info`, `warn`, `error`). `match <text>` keeps entries whose whole printed line, time and level name included, contains the text, ignoring case; it takes the rest of the line, so it goes last. The other clauses come in any order. Filters apply before `last`, so `last 20 level error` shows 20 errors. With `--follow` it prints the backlog (filtered, last `n`), then new matching entries until Ctrl-C. Tab completes source names from `nos-logd`, fetched on first use and kept for the session: a source that starts logging later appears in a new session.
- `clear bgp <instance> <peer> soft-in`: ask a live BGP session to resend its routes (an RFC 2918 route refresh); on a peer-group with `soft-reconfiguration-inbound`, re-evaluate the import policy over the kept routes instead and print the counts per family.
- `clear bgp <instance> <peer>`: release a peer held down by its maximum-prefix limit, and reset its session if it is up.

Examples from a running router:

```
lab-1> show bgp summary
bgp instance r1, router-id 1.1.1.1, AS 65001
Neighbor   AS     Remote-Id  State        Status  Up/Down   Hold  Keepalive  Peer-group  v4  v6  evpn  MsgRcvd  MsgSent
---------  -----  ---------  -----------  ------  -------  -----  ---------  ----------  --  --  ----  -------  -------
10.50.0.3  65002  2.2.2.2    Established  None      2m21s  1m30s        30s  pg1          0   0     0       12       12
lab-1> show interface brief
Interface  Admin  Oper  Speed  MTU  VRF  Member  Addresses
---------  -----  ----  -----  ---  ---  ------  ---------
eth0       up     up        -  1500  rt1  -       10.50.0.2/24
lab-1> show log nos-configd
2026-09-28T18:51:42.627Z  INFO nos-configd nos_config::persistence: loaded config from disk (path=/var/lib/nos/configd/config.yaml)
2026-09-28T18:51:42.704Z  INFO nos-configd nos_config::server: config IPC server listening (listen=unix:/run/nos/config.sock)
…
```

If one instance cannot answer, for example because it was just deleted, the shell says so for that instance and still shows the rest.

## Errors

- `error: unknown command: '…' (type 'help' for a list)`: no command matches these exact words. Check spelling and the number of arguments with `?`.
- `error: not in configuration mode — use 'configure <name>' first`: you used a configuration command in operational mode.
- `error: '…' is not a valid edit here (press ? to see what fits)`: no field or object matches these words, or a value has the wrong type, at your position or from the top of the tree. Type the start of the line and press `?`.
- `error: nos-configd reported an error: validation failed: …`: the commit was refused. Each line gives the place in the tree and the reason. The transaction is still open.
