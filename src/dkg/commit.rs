//! Evaluation of a commitment vector at a receiver index: `prod_k C_k^{j^k}`.
//!
//! Computed with Horner's rule, `acc = acc^j * C_k` from the highest `k` down, so
//! every scalar multiplication is by the small receiver index `j` instead of by
//! the full-size scalar `j^k`. Same result, about `log2(j)` doublings per
//! commitment instead of up to a full scalar's worth.

use ark_ec::ProjectiveCurve;
use ark_ff::PrimeField;

pub fn commitment_at<C: ProjectiveCurve>(commitments: &[C::Affine], j: usize) -> C {
    let j_repr = C::ScalarField::from(j as u64).into_repr();
    commitments.iter().rev().fold(C::zero(), |acc, cm| {
        let mut next = ProjectiveCurve::mul(acc, j_repr);
        next.add_assign_mixed(cm);
        next
    })
}

#[cfg(test)]
mod test {
    use super::*;
    use ark_ec::AffineCurve;
    use ark_ff::One;
    use rand::thread_rng;

    fn naive<C: ProjectiveCurve>(commitments: &[C::Affine], j: usize) -> C {
        let j_fr = C::ScalarField::from(j as u64);
        let mut acc = C::zero();
        let mut power = C::ScalarField::one();
        for cm in commitments.iter() {
            acc += cm.mul(power.into_repr());
            power *= j_fr;
        }
        acc
    }

    fn check<C: ProjectiveCurve>() {
        let rng = &mut thread_rng();
        for len in [0usize, 1, 2, 5, 33] {
            let commitments: Vec<C::Affine> =
                (0..len).map(|_| C::rand(rng).into_affine()).collect();
            for j in [0usize, 1, 2, 3, 17, 64, 255, 256] {
                assert_eq!(commitment_at::<C>(&commitments, j), naive::<C>(&commitments, j));
            }
        }
    }

    #[test]
    fn test_horner_matches_naive_bls() {
        check::<ark_bls12_381::G1Projective>();
    }

    #[test]
    fn test_horner_matches_naive_jubjub() {
        check::<ark_ed_on_bls12_381::EdwardsProjective>();
    }
}
