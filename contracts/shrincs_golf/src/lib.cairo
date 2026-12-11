//! Experimental account for the pinned 2,758-byte shrincs.golf verifier.
mod account;
mod image;
mod machine;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
mod reference_tests;

#[cfg(test)]
#[cfg(feature: "reference_vectors")]
mod vectors;
mod verifier;
