mod algorithms;
mod api;
mod claims;
mod claims_validate;
mod errors;
mod jws;
mod keys;
mod validation;

use pyo3::prelude::*;

// jsonwebtoken's CryptoProvider only auto-selects a backend when exactly one
// crypto feature is enabled. Enabling both compiles and passes the unit tests
// (which never touch crypto), but the module then panics on the first
// sign/verify — turn that runtime trap into a compile error.
#[cfg(all(feature = "rust_crypto", feature = "aws_lc_rs"))]
compile_error!(
    "enable exactly one crypto backend: build with \
     --no-default-features --features rust_crypto for the pure-Rust stack, \
     or keep the default aws_lc_rs feature"
);

#[pymodule]
fn _oxyjwt(m: &Bound<'_, PyModule>) -> PyResult<()> {
    errors::register(m)?;

    m.add_class::<keys::EncodingKey>()?;
    m.add_class::<keys::DecodingKey>()?;

    m.add_function(wrap_pyfunction!(api::encode, m)?)?;
    m.add_function(wrap_pyfunction!(api::encode_json, m)?)?;
    m.add_function(wrap_pyfunction!(api::decode, m)?)?;
    m.add_function(wrap_pyfunction!(api::decode_verified_complete, m)?)?;
    m.add_function(wrap_pyfunction!(api::get_unverified_header, m)?)?;
    m.add_function(wrap_pyfunction!(api::decode_unverified, m)?)?;
    m.add_function(wrap_pyfunction!(jws::jws_parse_compact, m)?)?;

    Ok(())
}
