# monero-oxide fuzzing

Coverage-guided fuzz targets for `monero-oxide`, built with
[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer).

## Targets

| Target | Exercises |
|--------|-----------|
| `transaction_read` | `Transaction::read` — parsing a transaction from untrusted bytes, plus parse/serialize round-trip consistency |
| `block_read` | `Block::read` — parsing a block (header + transactions) from untrusted bytes, plus round-trip consistency |

Both targets deserialize arbitrary bytes, which models the data a node accepts
from the P2P network or RPC. Each asserts that (1) the reader never panics and
(2) a value that parses re-serializes to bytes that parse back to an equal
value.

## Running

```sh
cargo +nightly fuzz run transaction_read
cargo +nightly fuzz run block_read
```

Reproduce and minimise a finding:

```sh
cargo +nightly fuzz run   transaction_read fuzz/artifacts/transaction_read/crash-<hash>
cargo +nightly fuzz tmin  transaction_read fuzz/artifacts/transaction_read/crash-<hash>
```
