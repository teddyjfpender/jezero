//! Experimental account for the pinned 2,758-byte shrincs.golf verifier.
mod account;
mod codec;
mod digest;
mod fts;
mod hash;
mod hypertree;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
mod reference_tests;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
mod vectors;
mod verifier;
