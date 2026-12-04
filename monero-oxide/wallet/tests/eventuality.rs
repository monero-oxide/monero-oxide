#![expect(missing_docs)]

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

use monero_oxide::transaction::Transaction;
use monero_wallet::address::{AddressType, MoneroAddress};

mod runner;

test!(
  eventuality,
  (
    async |_, mut builder: Builder, _| {
      // Add a standard address, a payment ID address, a subaddress, and a guaranteed address
      // Each have their own slight implications to eventualities
      builder.add_payment(
        MoneroAddress::new(
          Network::Mainnet,
          AddressType::Legacy,
          CompressedPoint::G.decompress().unwrap(),
          CompressedPoint::G.decompress().unwrap(),
        )
        .unwrap(),
        1,
      );
      builder.add_payment(
        MoneroAddress::new(
          Network::Mainnet,
          AddressType::LegacyIntegrated([0xaa; 8]),
          CompressedPoint::G.decompress().unwrap(),
          CompressedPoint::G.decompress().unwrap(),
        )
        .unwrap(),
        2,
      );
      builder.add_payment(
        MoneroAddress::new(
          Network::Mainnet,
          AddressType::Subaddress,
          CompressedPoint::G.decompress().unwrap(),
          CompressedPoint::G.decompress().unwrap(),
        )
        .unwrap(),
        3,
      );
      builder.add_payment(
        MoneroAddress::new(
          Network::Mainnet,
          AddressType::Featured { subaddress: false, payment_id: None, guaranteed: true },
          CompressedPoint::G.decompress().unwrap(),
          CompressedPoint::G.decompress().unwrap(),
        )
        .unwrap(),
        4,
      );
      let tx = builder.build().unwrap();
      let eventuality = Eventuality::from(tx.clone());
      assert_eq!(eventuality, Eventuality::read(&mut eventuality.serialize().as_slice()).unwrap());
      (tx, eventuality)
    },
    async |_, _, mut tx: Transaction, _, eventuality: Eventuality| {
      // 4 explicitly outputs added and one change output
      assert_eq!(tx.prefix().outputs.len(), 5);

      // The eventuality's available extra should be the actual TX's
      assert_eq!(tx.prefix().extra, eventuality.extra());

      // The TX should match
      assert!(eventuality.matches(&tx.clone().into()));

      // Mutate the TX
      let Transaction::V2 { proofs: Some(ref mut proofs), .. } = tx else {
        panic!("TX wasn't RingCT")
      };
      proofs.base.commitments[0] = Point::from(
        proofs.base.commitments[0].decompress().unwrap().into() + ED25519_BASEPOINT_POINT,
      )
      .compress();
      // Verify it no longer matches
      assert!(!eventuality.matches(&tx.clone().into()));
    },
  ),
);
