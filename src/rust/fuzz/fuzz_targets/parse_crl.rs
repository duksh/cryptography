#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the DER parser for X.509 CRLs in the #![forbid(unsafe_code)]
// cryptography-x509 crate. Malformed input is expected to error; the
// target hunts for panics.
fuzz_target!(|data: &[u8]| {
    let _ = asn1::parse_single::<cryptography_x509::crl::CertificateRevocationList<'_>>(data);
});
