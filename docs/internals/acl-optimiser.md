# ACL optimiser (`acl/src/compile/optimize.rs`, `keys.rs`)

- Passes, in order: split rules into filters (`rule.rs`) -> drop shadowed (all filters of a rule inside filters of ONE earlier kept rule) -> pop trailing rules whose action is the default's (never a `log` rule) -> pack: level = 1 + max level of earlier kept rules that overlap, else 0.
- Invariant: overlap may over-approximate (costs levels), never under-approximate; contains may under-approximate (a shadowed rule is kept). `tests/it/equivalence.rs` (proptest: naive first-match vs flower evaluation of the levels) guards it.
- `ponytail:` ceilings: O(n^2) pair tests; single-rule shadow cover (no union); no cross-rule prefix merge. Levels beyond `MAX_LEVELS` fail the compile (previous ACL stays).

