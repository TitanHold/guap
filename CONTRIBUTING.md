# Contributing to GUAP

1. Every crate in `guap` must keep `#![forbid(unsafe_code)]` and pass formatting, linting, offline tests, and dependency policy checks (`cargo fmt --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo test --workspace --offline`, `cargo deny --locked check advisories bans licenses sources`).
2. All 56 clean-room rules in `guap-e2e --r4-check` must pass with zero violations.
3. Mutating capabilities must never bypass the `ApprovalCard` human sign-off gate.
