#![no_main]

//! Fuzzes `Block::read`, the deserializer for blocks received as untrusted
//! bytes. `Block::read` parses the block header and every contained
//! transaction, so this target also exercises transaction parsing in context.
//!
//! Invariants checked:
//! 1. `Block::read` must never panic on arbitrary input.
//! 2. A parsed block must round-trip: re-serializing and re-parsing yields an
//!    equal `Block`.
//!
//! The `panic!`/`assert!` below are the intentional oracle for invariant 2.

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

use monero_oxide::block::Block;

fuzz_target!(|data: &[u8]| {
  let mut reader = Cursor::new(data);
  let Ok(block) = Block::read(&mut reader) else {
    return;
  };

  let reserialized = block.serialize();
  let mut reader = Cursor::new(&reserialized);
  match Block::read(&mut reader) {
    Ok(reparsed) => assert!(
      block == reparsed,
      "re-serializing a parsed block did not round-trip to an equal value",
    ),
    Err(e) => panic!("re-serializing a parsed block produced bytes that fail to parse: {e}"),
  }
});
