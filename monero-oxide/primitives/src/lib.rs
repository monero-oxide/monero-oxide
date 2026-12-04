#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

use sha3::{Digest as _, Keccak256};

mod bounds;
pub use bounds::*;

/// The Keccak-256 hash function.
pub fn keccak256(data: impl IntoIterator<Item = impl AsRef<[u8]>>) -> [u8; 32] {
  let mut digest = Keccak256::new();
  for data in data {
    digest.update(data.as_ref());
  }
  digest.finalize().into()
}
