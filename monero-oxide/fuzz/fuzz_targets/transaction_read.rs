#![no_main]

//! Fuzzes `Transaction::read`, the deserializer for transactions received as
//! untrusted bytes (e.g. off the P2P network or an RPC).
//!
//! Invariants checked:
//! 1. `Transaction::read` must never panic on arbitrary input; it must return
//!    `Ok` or `Err`. A panic here is the bug this target hunts for.
//! 2. If a byte string parses, then re-serializing it and parsing it again must
//!    yield an equal `Transaction` (parse/serialize round-trip consistency).
//!
//! The `panic!`/`assert!` below are intentional: they are the oracle libFuzzer
//! uses to detect a violation of invariant 2.

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

use monero_oxide::transaction::{NotPruned, Transaction};

fuzz_target!(|data: &[u8]| {
  let mut reader = Cursor::new(data);
  let Ok(tx) = Transaction::<NotPruned>::read(&mut reader) else {
    return;
  };

  let reserialized = tx.serialize();
  let mut reader = Cursor::new(&reserialized);
  match Transaction::<NotPruned>::read(&mut reader) {
    Ok(reparsed) => assert!(
      tx == reparsed,
      "re-serializing a parsed transaction did not round-trip to an equal value",
    ),
    Err(e) => panic!("re-serializing a parsed transaction produced bytes that fail to parse: {e}"),
  }
});
