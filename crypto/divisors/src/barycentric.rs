use core::{
  ops::{AddAssign, Mul},
  iter::successors,
};
use std_shims::{vec, vec::Vec};

use ff::{Field, PrimeField, BatchInvert as _};

/// The coefficients for a univariate polynomial with the leading coefficient _first_.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone)]
struct UnivariatePoly<F>(Vec<F>);

impl<F: Field> AddAssign<&Self> for UnivariatePoly<F> {
  /// Panics if the polynomials are of different lengths.
  fn add_assign(&mut self, rhs: &Self) {
    assert_eq!(self.0.len(), rhs.0.len());
    for i in 0 .. self.0.len() {
      self.0[i] += rhs.0[i];
    }
  }
}

impl<F: Field> Mul<F> for UnivariatePoly<F> {
  type Output = Self;
  fn mul(mut self, scalar: F) -> Self {
    for coeff in &mut self.0 {
      *coeff *= scalar;
    }
    self
  }
}

impl<F: Field> UnivariatePoly<F> {
  #[cfg(test)]
  fn eval(&self, x: F) -> F {
    self.0.iter().fold(F::ZERO, |acc, coeff| (acc * x) + coeff)
  }

  // Mul by `x + c`.
  fn mul_x_c(&mut self, c: F) {
    let coeffs = &mut self.0;
    coeffs.push(F::ZERO);
    let mut prior_coeff = coeffs[0];
    for coeff in &mut coeffs[1 ..] {
      let this_coeff = *coeff;
      *coeff += prior_coeff * c;
      prior_coeff = this_coeff;
    }
  }

  /// Divide the polynomial by `x + c` for given `c`.
  ///
  /// Executes in time variable to the length of the polynomial.
  fn div_x_c(mut self, c: F) -> (Self, F) {
    let coeffs = &mut self.0;
    if coeffs.is_empty() {
      return (Self(vec![]), F::ZERO);
    }
    let mut new_coeff = coeffs.remove(0);
    for coeff in coeffs {
      let this_coeff = *coeff;
      *coeff = new_coeff;
      new_coeff = this_coeff - (new_coeff * c);
    }
    let remainder = new_coeff;
    (self, remainder)
  }
}

#[derive(Clone)]
pub struct Domain<F: Field> {
  pub points: Vec<F>,
  pub jumps: Vec<usize>,
  pub size: usize,
}

pub(crate) struct Degree1Evals<'a, F: Field> {
  domain: &'a Domain<F>,
  coeff: F,
  next: usize,
  current: F,
}

impl<F: Field> Iterator for Degree1Evals<'_, F> {
  type Item = F;

  fn next(&mut self) -> Option<Self::Item> {
    let current = self.current;
    for _ in 0..self.domain.jumps[self.next] {
      self.current += self.coeff;
    }
    self.current += self.coeff;
    self.next += 1;
    Some(current)
  }
}

/// Acepts 0 and any non-square
pub fn default_filter<F: Field>(x: F) -> bool {
  // To be on the curve is to be an square, which is true for 0 too, but
  // we make an exception for it.
  if x == F::ZERO {
    true
  } else {
    let is_square: bool = x.sqrt().is_some().into();
    !is_square
  }
}

/// Accepts points not in a curve y^2 = x^3 + x + b
pub fn in_curve_filter<F: Field>(b: F, x: F) -> bool {
  let yy = x.square() * x + x + b;
  let is_square: bool = yy.sqrt().is_some().into();
  !is_square
}

impl<F: PrimeField> Domain<F> {
  fn new(size: usize, domain_filter: impl Fn(F) -> bool) -> Self {
    let mut points: Vec<F> = Vec::with_capacity(size);
    let mut jumps: Vec<usize> = Vec::with_capacity(size);

    jumps.push(0);
    for i in successors(Some(0u64), |x| Some(x + 1)) {
      if points.len() == size {
        break;
      }
      let x = F::from(i);
      if domain_filter(x) {
        points.push(x);
        jumps.push(0);
      } else {
        *jumps.last_mut().unwrap() += 1;
      }
    }

    Self { points, jumps, size }
  }

  pub(crate) fn degree_1_evals(&self, coefficient: F, constant: F) -> Degree1Evals<'_, F> {
    let mut first_eval = constant;
    for _ in 0..self.jumps[0] {
      first_eval += coefficient;
    };
    let current = first_eval;
    Degree1Evals { domain: self, coeff: coefficient, next: 1, current }
  }
}

struct Weights<F: Field> {
  weight_inverses: Vec<F>,
  domain: Domain<F>,
  l: UnivariatePoly<F>,
}

impl<F: PrimeField> Weights<F> {
  fn l(domain: &Domain<F>) -> UnivariatePoly<F> {
    assert_ne!(domain.size, 0);

    let mut poly = UnivariatePoly(vec![F::ONE]);
    for point in &domain.points {
      poly.mul_x_c(-*point);
    }
    poly
  }

  fn new(domain_size: usize, domain_filter: impl Fn(F) -> bool) -> Self {
    assert_ne!(domain_size, 0);

    let domain = Domain::new(domain_size, domain_filter);

    let mut weights = Vec::new();

    for i in 0..domain_size {
      let mut weight = F::ONE;
      let xi = domain.points[i];
      for j in 0..i {
        let xj = domain.points[j];
        weight *= xi - xj;
      }
      for j in (i + 1)..domain_size {
        let xj = domain.points[j];
        weight *= xi - xj;
      }
      weights.push(weight);
    }

    let mut weight_inverses = weights;
    (&mut weight_inverses).batch_invert();

    Weights { weight_inverses, l: Self::l(&domain), domain }
  }

  fn li(&self, i: usize) -> UnivariatePoly<F> {
    ({
      let point = self.domain.points[i];
      let (li, rem) = self.l.clone().div_x_c(-point);
      // The `l` polynomial is the product of `x - x_i`, ensuring we can divide out `x - x_i`
      debug_assert_eq!(rem, F::ZERO);
      li
    }) * self.weight_inverses[i]
  }
}

/// A precomputed box which can perform Lagrange interpolation.
///
/// This box is able to interpolate evaluations of a polynomial to recover the original polynomial.
/// Notably, when this box is constructed, the degree of the output polynomial must be specified,
/// and the amount of evaluations provided MUST exceed the degree of the output polynomial.
#[derive(Clone)]
pub struct Interpolator<F: Field> {
  domain: Domain<F>,
  lagrange_polys: Vec<UnivariatePoly<F>>,
}

impl<F: PrimeField> Interpolator<F> {
  /// Create a new box eligible for Lagrange interpolation.
  ///
  /// This may panic if the degree is `usize::MAX`.
  pub fn new(degree: usize, domain_filter: impl Fn(F) -> bool) -> Self {
    let domain_size = degree + 1;
    let weights = Weights::new(domain_size, domain_filter);
    let mut lagrange_polys = Vec::with_capacity(domain_size);
    for i in 0 .. domain_size {
      let li = weights.li(i);
      lagrange_polys.push(li);
    }
    Self { lagrange_polys, domain: weights.domain }
  }

  pub(super) fn degree(&self) -> usize {
    self.lagrange_polys.len() - 1
  }

  /// Attempt to reconstruct the original polynomial via interpolation.
  ///
  /// The returned polynomial will have its leading coefficient _last_.
  ///
  /// Returns `None` if not enough evaluations were provided to attempt interpolation. Returns
  /// garbage if the polynomial's degree exceeds this interpolator's.
  pub(super) fn interpolate(&self, evals: &[F]) -> Option<Vec<F>> {
    if evals.len() < self.lagrange_polys.len() {
      None?;
    }

    let mut poly = vec![F::ZERO; evals.len()];
    for (eval, li) in evals.iter().zip(&self.lagrange_polys) {
      for (res, li) in poly.iter_mut().zip(li.0.iter().rev()) {
        *res += *li * *eval;
      }
    }
    Some(poly)
  }

  pub(crate) fn domain(&self) -> &Domain<F> {
    &self.domain
  }
}

#[test]
fn test_div_x_c() {
  use rand_core::OsRng;
  use dalek_ff_group::Scalar;
  use crate::Poly;

  {
    assert_eq!(
      UnivariatePoly(vec![]).div_x_c(Scalar::random(&mut OsRng)),
      (UnivariatePoly(vec![]), Scalar::ZERO)
    );
  }
  {
    let c0 = Scalar::random(&mut OsRng);
    assert_eq!(
      UnivariatePoly(vec![c0]).div_x_c(Scalar::random(&mut OsRng)),
      (UnivariatePoly(vec![]), c0)
    );
  }
  for i in 2 .. 256 {
    let mut coeffs = UnivariatePoly(vec![Scalar::ZERO; i]);
    for coeff in &mut coeffs.0 {
      *coeff = Scalar::random(&mut OsRng);
    }
    let poly = Poly::<Scalar> {
      zero_coefficient: *coeffs.0.last().unwrap(),
      x_coefficients: coeffs.0[.. (i - 1)].iter().copied().rev().collect(),
      yx_coefficients: vec![],
      y_coefficients: vec![],
    };
    let denom = Scalar::random(&mut OsRng);
    let (coeffs_div, coeffs_rem) = coeffs.div_x_c(denom);
    let (mut poly_div, poly_rem) = poly.div_rem(&Poly {
      zero_coefficient: denom,
      x_coefficients: vec![Scalar::ONE],
      yx_coefficients: vec![],
      y_coefficients: vec![],
    });
    assert_eq!(*coeffs_div.0.last().unwrap(), poly_div.zero_coefficient);
    assert_eq!(poly_div.x_coefficients.pop(), Some(Scalar::ZERO));
    assert_eq!(
      &coeffs_div.0[.. (coeffs_div.0.len() - 1)].iter().copied().rev().collect::<Vec<_>>(),
      &poly_div.x_coefficients
    );
    assert!(poly_div.yx_coefficients.is_empty());
    assert!(poly_div.y_coefficients.is_empty());
    assert_eq!(coeffs_rem, poly_rem.zero_coefficient);
    assert!(poly_rem.x_coefficients.is_empty());
    assert!(poly_rem.yx_coefficients.is_empty());
    assert!(poly_rem.y_coefficients.is_empty());
  }
}

#[test]
fn interpolation() {
  use rand_core::OsRng;
  use dalek_ff_group::Scalar;

  for i in 2 .. 256 {
    let mut evals = vec![Scalar::ZERO; i];
    for eval in &mut evals {
      *eval = Scalar::random(&mut OsRng);
    }

    let interpolator = Interpolator::new(i - 1, default_filter);

    let coeffs =
      UnivariatePoly(interpolator.interpolate(&evals).unwrap().into_iter().rev().collect());

    let domain = interpolator.domain();

    for (eval, x) in evals.into_iter().zip(&domain.points) {
      assert_eq!(coeffs.eval(*x), eval);
    }
  }
}
