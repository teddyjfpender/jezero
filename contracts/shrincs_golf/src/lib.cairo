//! Experimental account for the pinned 2,758-byte shrincs.golf verifier.
mod account;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
#[cfg(feature: "blake2s")]
mod blake_reference_tests;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
#[cfg(feature: "blake2s")]
mod blake_vectors;
mod codec;
mod digest;
mod fts;
mod hash;
mod hypertree;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
#[cfg(not(feature: "blake2s"))]
mod reference_tests;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
mod vectors;
mod verifier;
mod wots;
