use core::ops::Deref as _;
use std_shims::{
  sync::{Arc, Mutex},
  io::{self, Read, Write},
  collections::HashMap,
};

use rand_core::{RngCore, CryptoRng, SeedableRng as _};
use rand_chacha::ChaCha20Rng;

use subtle::{ConstantTimeEq as _, ConditionallySelectable as _};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use curve25519_dalek::{scalar::Scalar, edwards::EdwardsPoint};

use group::{ff::PrimeField as _, Group as _, GroupEncoding as _};

use transcript::{Transcript, RecommendedTranscript};
use dalek_ff_group as dfg;
use frost::{
  curve::Ed25519,
  Participant, FrostError, ThresholdKeys, ThresholdView,
  algorithm::{WriteAddendum, Algorithm},
};

use monero_ed25519::{Point, CompressedPoint};

use crate::{MAX_RING_SIZE, ClsagContext, Clsag};

impl ClsagContext {
  fn transcript<T: Transcript>(&self, transcript: &mut T) {
    // Doesn't domain separate as this is considered part of the larger CLSAG proof

    // Ring index
    transcript.append_message(b"signer_index", [self.decoys.signer_index()]);

    // Ring
    for (i, pair) in self.decoys.ring().iter().enumerate() {
      // Doesn't include global output indexes as CLSAG doesn't care/won't be affected by it
      // They're just a unreliable reference to this data which will be included in the message
      // if somehow relevant
      transcript.append_message(b"member", [u8::try_from(i).expect("ring size exceeded 255")]);
      // This also transcripts the key image generator since it's derived from this key
      transcript.append_message(b"key", pair[0].compress().to_bytes());
      transcript.append_message(b"commitment", pair[1].compress().to_bytes());
    }

    // Doesn't include the commitment's parts as the above ring + index includes the commitment
    // The only potential malleability would be if the G/H relationship is known, breaking the
    // discrete log problem, which breaks everything already
  }
}

/// A channel to send the mask to use for the pseudo-out (rerandomized commitment) with.
///
/// A mask must be sent along this channel before any preprocess addendums are handled.
pub struct ClsagMultisigMaskSender {
  buf: Arc<Mutex<Option<Scalar>>>,
}
struct ClsagMultisigMaskReceiver {
  buf: Arc<Mutex<Option<Scalar>>>,
}
impl ClsagMultisigMaskSender {
  fn new() -> (ClsagMultisigMaskSender, ClsagMultisigMaskReceiver) {
    let buf = Arc::new(Mutex::new(None));
    (ClsagMultisigMaskSender { buf: buf.clone() }, ClsagMultisigMaskReceiver { buf })
  }

  /// Send a mask to a CLSAG multisig instance.
  pub fn send(self, mask: Scalar) {
    // There is no risk this was prior set as this consumes `self`, which does not implement
    // `Clone`
    *self.buf.lock() = Some(mask);
  }
}
impl ClsagMultisigMaskReceiver {
  fn recv(self) -> Option<Scalar> {
    let mut lock = self.buf.lock();
    // This is safe as this method may only be called once
    let res = lock.take();
    (*lock).zeroize();
    res
  }
}
impl Drop for ClsagMultisigMaskReceiver {
  fn drop(&mut self) {
    (*self.buf.lock()).zeroize();
  }
}
impl ZeroizeOnDrop for ClsagMultisigMaskReceiver {}

/// Addendum produced during the signing process.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ClsagAddendum {
  key_image_share: dfg::EdwardsPoint,
}

impl ClsagAddendum {
  /// The key image share within this addendum.
  pub fn key_image_share(&self) -> dfg::EdwardsPoint {
    self.key_image_share
  }
}

impl WriteAddendum for ClsagAddendum {
  fn write<W: Write>(&self, writer: &mut W) -> io::Result<()> {
    writer.write_all(&self.key_image_share.compress().to_bytes())
  }
}

#[derive(Clone, PartialEq, Eq, Zeroize)]
struct Interim {
  p: Scalar,
  c: Scalar,

  clsag: Clsag,
  pseudo_out: EdwardsPoint,
}

/// FROST-inspired algorithm for producing a CLSAG signature.
///
/// Before this has its `process_addendum` called, a mask must be set. Before this has its
/// `sign_share` called, all addendums (a non-zero amount) must be processed with
/// `process_addendum`. Before `verify`, `verify_share` are called, `sign_share` must be called.
/// Violation of this timeline is fundamentally incorrect and may cause panics.
///
/// The message signed is expected to be a 32-byte value. Per Monero, it's the keccak256 hash of
/// the transaction data which is signed. This will panic if the message is not a 32-byte value.
pub struct ClsagMultisig {
  transcript: RecommendedTranscript,

  key_image_generator: EdwardsPoint,
  /*
    This is fine to skip, even if not preferable. These are sent over the wire during signing and
    accordingly reasonably public. Anyone who observes them could reconstruct the key image and see
    the set who signed, but that's it.
  */
  key_image_shares: HashMap<[u8; 32], dfg::EdwardsPoint>,
  image: dfg::EdwardsPoint,

  context: ClsagContext,

  mask_recv: Option<ClsagMultisigMaskReceiver>,
  mask: Option<Scalar>,

  msg_hash: Option<[u8; 32]>,
  interim: Option<Interim>,
}

impl Drop for ClsagMultisig {
  fn drop(&mut self) {
    let Self {
      transcript,
      key_image_generator,
      key_image_shares,
      image,
      // `ClsagContext` implements `ZeroizeOnDrop`
      context: _,
      mask_recv,
      mask,
      msg_hash,
      interim,
    } = self;
    transcript.zeroize();
    key_image_generator.zeroize();
    #[allow(clippy::iter_over_hash_type)]
    for key_image_share in key_image_shares.values_mut() {
      key_image_share.zeroize();
    }
    image.zeroize();
    // `ClsagMultisigMaskReceiver` implements `ZeroizeOnDrop`
    *mask_recv = None;
    mask.zeroize();
    msg_hash.zeroize();
    interim.zeroize();
  }
}
impl ZeroizeOnDrop for ClsagMultisig {}

impl ClsagMultisig {
  /// Construct a new instance of multisignature CLSAG signing.
  pub fn new(
    transcript: RecommendedTranscript,
    context: ClsagContext,
  ) -> (ClsagMultisig, ClsagMultisigMaskSender) {
    let (mask_send, mask_recv) = ClsagMultisigMaskSender::new();
    (
      ClsagMultisig {
        transcript,

        key_image_generator: Point::biased_hash(
          context.decoys.signer_ring_members()[0].compress().to_bytes(),
        )
        .into(),
        key_image_shares: HashMap::new(),
        image: dfg::EdwardsPoint::identity(),

        context,

        mask_recv: Some(mask_recv),
        mask: None,

        msg_hash: None,
        interim: None,
      },
      mask_send,
    )
  }

  /// The key image generator used by the signer.
  pub fn key_image_generator(&self) -> EdwardsPoint {
    self.key_image_generator
  }
}

impl Algorithm<Ed25519> for ClsagMultisig {
  type Transcript = RecommendedTranscript;
  type Addendum = ClsagAddendum;
  // We output the CLSAG and the key image, which requires an interactive protocol to obtain
  type Signature = (Clsag, EdwardsPoint);

  // We need the nonce represented against both G and the key image generator
  fn nonces(&self) -> Vec<Vec<dfg::EdwardsPoint>> {
    vec![vec![dfg::EdwardsPoint::generator(), dfg::EdwardsPoint(self.key_image_generator)]]
  }

  // We also publish our share of the key image
  fn preprocess_addendum<R: RngCore + CryptoRng>(
    &mut self,
    _rng: &mut R,
    keys: &ThresholdKeys<Ed25519>,
  ) -> ClsagAddendum {
    ClsagAddendum {
      key_image_share: dfg::EdwardsPoint(self.key_image_generator) *
        keys.original_secret_share().deref(),
    }
  }

  fn read_addendum<R: Read>(&self, reader: &mut R) -> io::Result<ClsagAddendum> {
    let mut bytes = [0; 32];
    reader.read_exact(&mut bytes)?;
    // dfg ensures the point is torsion free
    let xH = Option::<dfg::EdwardsPoint>::from(dfg::EdwardsPoint::from_bytes(&bytes))
      .ok_or_else(|| io::Error::other("invalid key image"))?;
    // Ensure this is a canonical point
    if xH.to_bytes() != bytes {
      Err(io::Error::other("non-canonical key image"))?;
    }

    Ok(ClsagAddendum { key_image_share: xH })
  }

  fn process_addendum(
    &mut self,
    view: &ThresholdView<Ed25519>,
    l: Participant,
    addendum: ClsagAddendum,
  ) -> Result<(), FrostError> {
    if bool::from(view.group_key().is_identity()) {
      Err(FrostError::InternalError(
        "CLSAG is being signed by a key whose key image is the identity",
      ))?;
    }
    if bool::from(!view.group_key().0.ct_eq(&self.context.decoys.signer_ring_members()[0].into())) {
      Err(FrostError::InternalError("CLSAG is being signed with a distinct key than intended"))?;
    }

    let mut offset = Scalar::ZERO;
    if let Some(mask_recv) = self.mask_recv.take() {
      self.transcript.domain_separate(b"CLSAG");
      // Transcript the ring
      self.context.transcript(&mut self.transcript);
      // Fetch the mask from the Mutex
      // We set it to a variable to ensure our view of it is consistent
      // It was this or a mpsc channel... std doesn't have oneshot :/
      let mask = mask_recv
        .recv()
        .ok_or(FrostError::InternalError("CLSAG mask was not provided before process_addendum"))?;
      if bool::from(mask.ct_eq(&self.context.commitment.mask.into())) {
        Err(FrostError::InternalError(
          "CLSAG pseudo-out's mask is equal to spent output's commitment's",
        ))?;
      }
      self.mask = Some(mask);
      // Transcript the mask
      self.transcript.append_message(b"mask", mask.to_bytes());

      // Set the offset applied to the first participant
      offset = view.offset();
    }

    // Transcript this participant's contribution
    self.transcript.append_message(b"participant", u16::from(l).to_le_bytes());
    self
      .transcript
      .append_message(b"key_image_share", addendum.key_image_share.compress().to_bytes());

    // Accumulate the interpolated share
    let interpolated_key_image_share = ((addendum.key_image_share *
      view
        .interpolation_factor(l)
        .ok_or(FrostError::InternalError("processing addendum for non-participant"))?) *
      view.scalar()) +
      dfg::EdwardsPoint(self.key_image_generator * offset);
    self.image += interpolated_key_image_share;

    self
      .key_image_shares
      .insert(view.verification_share(l).to_bytes(), interpolated_key_image_share);

    Ok(())
  }

  fn transcript(&mut self) -> &mut Self::Transcript {
    &mut self.transcript
  }

  fn sign_share(
    &mut self,
    view: &ThresholdView<Ed25519>,
    nonce_sums: &[Vec<dfg::EdwardsPoint>],
    nonces: Vec<Zeroizing<dfg::Scalar>>,
    msg_hash: &[u8],
  ) -> dfg::Scalar {
    // Use the transcript to get a seeded random number generator
    //
    // The transcript contains private data, preventing passive adversaries from recreating this
    // process even if they have access to the commitments/key image share broadcast so far
    //
    // Specifically, the transcript contains the signer's index within the ring, along with the
    // opening of the commitment being re-randomized (and what it's re-randomized to)
    let mut rng = ChaCha20Rng::from_seed(self.transcript.rng_seed(b"decoy_responses"));

    let msg_hash = msg_hash.try_into().expect("CLSAG message hash should be 32-bytes");
    self.msg_hash = Some(msg_hash);

    let sign_core = Clsag::sign_core(
      &mut rng,
      &self.image,
      &self.context,
      self.mask.expect("mask wasn't set within process_addendum"),
      &msg_hash,
      nonce_sums[0][0].0,
      nonce_sums[0][1].0,
    );
    self.interim = Some(Interim {
      p: sign_core.key_challenge,
      c: sign_core.challenged_mask,
      clsag: sign_core.incomplete_clsag,
      pseudo_out: sign_core.pseudo_out,
    });

    // r - p x, where p is the challenge for the keys
    *nonces[0] - sign_core.key_challenge * view.secret_share().deref()
  }

  fn verify(
    &self,
    _: dfg::EdwardsPoint,
    _: &[Vec<dfg::EdwardsPoint>],
    sum: dfg::Scalar,
  ) -> Option<Self::Signature> {
    let interim = self.interim.as_ref().expect("verify called before sign_share");
    let mut clsag = interim.clsag.clone();
    {
      // We produced shares as `r - p x`, yet the signature is actually `r - p x - c x`
      // Substract `c x` (saved as `c`) now
      let signer_s = monero_ed25519::Scalar::from(sum - interim.c);
      for s_index in 0 ..= MAX_RING_SIZE {
        if usize::from(s_index) == clsag.s.len() {
          break;
        }
        let signer_index = s_index.ct_eq(&self.context.decoys.signer_index());
        clsag.s[usize::from(s_index)].conditional_assign(&signer_s, signer_index);
      }
    }
    if clsag
      .verify(
        self
          .context
          .decoys
          .ring()
          .iter()
          .map(|m| [m[0].compress(), m[1].compress()])
          .collect::<Vec<_>>(),
        &CompressedPoint::from(self.image.0.compress().to_bytes()),
        &CompressedPoint::from(interim.pseudo_out.compress().to_bytes()),
        self.msg_hash.as_ref().expect("verify called before sign_share"),
      )
      .is_ok()
    {
      return Some((clsag, interim.pseudo_out));
    }
    None
  }

  fn verify_share(
    &self,
    verification_share: dfg::EdwardsPoint,
    nonces: &[Vec<dfg::EdwardsPoint>],
    share: dfg::Scalar,
  ) -> Result<Vec<(dfg::Scalar, dfg::EdwardsPoint)>, ()> {
    let interim = self.interim.as_ref().expect("verify_share called before sign_share");

    // For a share `r - p x`, the following two equalities should hold:
    // - `(r - p x)G == R.0 - pV`, where `V = xG`
    // - `(r - p x)H == R.1 - pK`, where `K = xH` (the key image share)
    //
    // This is effectively a discrete log equality proof for:
    // V, K over G, H
    // with nonces
    // R.0, R.1
    // and solution
    // s
    //
    // Which is a batch-verifiable rewrite of the traditional CP93 proof
    // (and also writable as Generalized Schnorr Protocol)
    //
    // That means that given a proper challenge, this alone can be certainly argued to prove the
    // key image share is well-formed and the provided signature so proves for that.

    // This is a bit funky as it doesn't prove the nonces are well-formed however. They're part of
    // the prover data/transcript for a CP93/GSP proof, not part of the statement. This practically
    // is fine, for a variety of reasons (given a consistent `x`, a consistent `r` can be
    // extracted, and the nonces as used in CLSAG are also part of its prover data/transcript).

    let key_image_share = self.key_image_shares[&verification_share.to_bytes()];

    // Hash every variable relevant here, using the hash output as the random weight
    let mut weight_transcript =
      RecommendedTranscript::new(b"monero-oxide v0.1 ClsagMultisig::verify_share");
    weight_transcript.append_message(b"G", dfg::EdwardsPoint::generator().to_bytes());
    weight_transcript.append_message(b"H", self.key_image_generator.to_bytes());
    weight_transcript.append_message(b"xG", verification_share.to_bytes());
    weight_transcript.append_message(b"xH", key_image_share.to_bytes());
    weight_transcript.append_message(b"rG", nonces[0][0].to_bytes());
    weight_transcript.append_message(b"rH", nonces[0][1].to_bytes());
    weight_transcript.append_message(b"c", interim.p.to_repr());
    weight_transcript.append_message(b"s", share.to_repr());
    let weight = weight_transcript.challenge(b"weight");
    let weight = Scalar::from_bytes_mod_order_wide(&weight.into());

    let part_one = vec![
      (share, dfg::EdwardsPoint::generator()),
      // -(R.0 - pV) == -R.0 + pV
      (-dfg::Scalar::ONE, nonces[0][0]),
      (interim.p, verification_share),
    ];

    let mut part_two = vec![
      (weight * share, dfg::EdwardsPoint(self.key_image_generator)),
      // -(R.1 - pK) == -R.1 + pK
      (-weight, nonces[0][1]),
      (weight * interim.p, key_image_share),
    ];

    let mut all = part_one;
    all.append(&mut part_two);
    Ok(all)
  }
}
