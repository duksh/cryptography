#![no_main]
use libfuzzer_sys::fuzz_target;

// Fuzz the DER parser for X.509 certificates. This exercises the
// hand-rolled ASN.1 decoding in cryptography-x509 (a #![forbid(unsafe_code)]
// crate) against arbitrary attacker-controlled input. A parse error is the
// expected outcome for malformed input; the target is looking for panics.
fuzz_target!(|data: &[u8]| {
    let _ = asn1::parse_single::<cryptography_x509::certificate::Certificate<'_>>(data);
});
