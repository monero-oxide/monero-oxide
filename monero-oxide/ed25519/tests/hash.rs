//! Tests for the `Hash` implementation of `Point`.

use std::collections::HashSet;

use monero_ed25519::Point;

#[test]
fn equal_points_have_equal_hashes() {
  let a = Point::biased_hash([0; 32]);
  let b = Point::biased_hash([0; 32]);
  let c = Point::biased_hash([1; 32]);

  let mut set = HashSet::new();

  assert!(set.insert(a));
  assert!(!set.insert(b));
  assert!(set.insert(c));
}
