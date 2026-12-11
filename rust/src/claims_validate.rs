use std::collections::HashSet;

use jsonwebtoken::get_current_timestamp;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};

use crate::errors;
use crate::validation::DecodeValidation;

/// Spec claims that `required_spec_claims` can hold, in a fixed order.
///
/// `Validation::required_spec_claims` is a `HashSet`, so iterating it directly
/// makes the reported missing claim depend on hash seeding and therefore differ
/// between processes. Walking a constant list instead keeps the error stable and
/// skips the set iteration when nothing is required.
const REQUIRABLE_SPEC_CLAIMS: [&str; 6] = ["aud", "exp", "iat", "iss", "nbf", "sub"];

enum NumericClaim {
    Missing,
    Invalid,
    /// Signed and wider than u64 so negative claims (and floats outside the
    /// u64 range) can flow through the same comparisons PyJWT makes with
    /// `int(payload[claim])`, which accepts bools and negatives.
    Value(i128),
}

fn parse_numeric_claim_py(value: Option<Bound<'_, PyAny>>) -> NumericClaim {
    let Some(value) = value else {
        return NumericClaim::Missing;
    };
    if value.is_none() {
        return NumericClaim::Invalid;
    }
    // PyJWT does int(payload[claim]): a bool is an int (True -> 1,
    // False -> 0), so accept both instead of rejecting them.
    if let Ok(b) = value.extract::<bool>() {
        return NumericClaim::Value(if b { 1 } else { 0 });
    }
    if let Ok(u) = value.extract::<u64>() {
        NumericClaim::Value(u as i128)
    } else if let Ok(i) = value.extract::<i64>() {
        NumericClaim::Value(i as i128)
    } else if let Ok(i) = value.extract::<i128>() {
        // Arbitrary-precision Python ints beyond i64 (PyJWT's int()
        // accepts them; exp = 10**25 must not become a parse error).
        NumericClaim::Value(i)
    } else if let Ok(f) = value.extract::<f64>() {
        // Catches floats and ints beyond i128 (10**40): Rust's `as`
        // saturates at the i128 bounds, which lands such values on the
        // same side of any realistic clock as Python's arbitrary-precision
        // int() would.
        if f.is_finite() {
            NumericClaim::Value(f as i128)
        } else {
            NumericClaim::Invalid
        }
    } else {
        NumericClaim::Invalid
    }
}

fn audience_matches_py(claim: &Bound<'_, PyAny>, expected: &HashSet<String>) -> bool {
    if claim.is_instance_of::<PyString>() {
        if let Ok(s) = claim.extract::<&str>() {
            return !s.is_empty() && expected.contains(s);
        }
    } else if let Ok(items) = claim.cast::<PyList>() {
        if items.is_empty() {
            return false;
        }
        let mut any_match = false;
        for item in items.iter() {
            if item.is_instance_of::<PyString>() {
                if let Ok(s) = item.extract::<&str>() {
                    if !s.is_empty() && expected.contains(s) {
                        any_match = true;
                    }
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }
        return any_match;
    }
    false
}

fn issuer_matches_py(claim: &Bound<'_, PyAny>, expected: &HashSet<String>) -> bool {
    if claim.is_instance_of::<PyString>() {
        if let Ok(s) = claim.extract::<&str>() {
            return expected.contains(s);
        }
    } else if let Ok(items) = claim.cast::<PyList>() {
        for item in items.iter() {
            if item.is_instance_of::<PyString>() {
                if let Ok(s) = item.extract::<&str>() {
                    if expected.contains(s) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Validate standard claims directly on a PyDict claims object.
pub fn validate_claims_dict(
    claims: &Bound<'_, PyDict>,
    decode_val: &DecodeValidation,
) -> PyResult<()> {
    let options = &decode_val.validation;
    if !options.required_spec_claims.is_empty() {
        for required in REQUIRABLE_SPEC_CLAIMS {
            if !options.required_spec_claims.contains(required) {
                continue;
            }
            let is_present = match claims.get_item(required) {
                Ok(Some(value)) => !value.is_none(),
                _ => false,
            };
            if !is_present {
                return Err(errors::missing_required_claim(required));
            }
        }
    }

    let now = get_current_timestamp();

    if options.validate_exp || options.validate_nbf || decode_val.validate_iat {
        let exp_claim = parse_numeric_claim_py(claims.get_item("exp").ok().flatten());
        let nbf_claim = parse_numeric_claim_py(claims.get_item("nbf").ok().flatten());
        let iat_claim = parse_numeric_claim_py(claims.get_item("iat").ok().flatten());

        if options.validate_exp && matches!(exp_claim, NumericClaim::Invalid) {
            return Err(errors::decode_error(
                "Expiration Time claim (exp) must be an integer.",
            ));
        }
        if options.validate_nbf && matches!(nbf_claim, NumericClaim::Invalid) {
            return Err(errors::decode_error(
                "Not Before claim (nbf) must be an integer.",
            ));
        }
        if decode_val.validate_iat && matches!(iat_claim, NumericClaim::Invalid) {
            return Err(errors::InvalidIssuedAtError::new_err(
                "Issued At claim (iat) must be an integer.",
            ));
        }

        let now_i = now as i128;
        let leeway_i = options.leeway as i128;
        let reject_i = options.reject_tokens_expiring_in_less_than as i128;

        if let NumericClaim::Value(exp) = exp_claim {
            // The max-exp rejection only makes sense for future timestamps;
            // an already-expired (negative) claim must surface as
            // ExpiredSignatureError, matching PyJWT.
            if exp >= 0 && exp < reject_i {
                return Err(errors::invalid_token("Invalid token"));
            }
            if options.validate_exp
                && exp.saturating_sub(reject_i) <= now_i.saturating_sub(leeway_i)
            {
                return Err(errors::ExpiredSignatureError::new_err(
                    "Signature has expired",
                ));
            }
        }

        if let NumericClaim::Value(nbf) = nbf_claim {
            if options.validate_nbf && nbf > now_i.saturating_add(leeway_i) {
                return Err(errors::ImmatureSignatureError::new_err(
                    "The token is not yet valid (nbf)",
                ));
            }
        }

        if let NumericClaim::Value(iat) = iat_claim {
            if decode_val.validate_iat && iat > now_i.saturating_add(leeway_i) {
                return Err(errors::ImmatureSignatureError::new_err(
                    "The token is not yet valid (iat)",
                ));
            }
        }
    }

    if decode_val.validate_sub {
        match claims.get_item("sub") {
            Ok(Some(val)) => {
                if !val.is_none() {
                    if val.is_instance_of::<PyString>() {
                        let sub = val
                            .extract::<&str>()
                            .map_err(|_| errors::InvalidSubjectError::new_err("Invalid subject"))?;
                        if let Some(expected_sub) = options.sub.as_deref() {
                            if sub != expected_sub {
                                return Err(errors::InvalidSubjectError::new_err(
                                    "Invalid subject",
                                ));
                            }
                        }
                    } else {
                        return Err(errors::InvalidSubjectError::new_err(
                            "Subject must be a string",
                        ));
                    }
                }
            }
            Ok(None) => (),
            Err(_) => return Err(errors::InvalidSubjectError::new_err("Invalid subject")),
        }
    }

    if let Some(expected_iss) = options.iss.as_ref() {
        match claims.get_item("iss") {
            Ok(None) => return Err(errors::InvalidIssuerError::new_err("Invalid issuer")),
            Ok(Some(val)) if val.is_none() => {
                return Err(errors::InvalidIssuerError::new_err("Invalid issuer"))
            }
            Ok(Some(val)) => {
                if !issuer_matches_py(&val, expected_iss) {
                    return Err(errors::InvalidIssuerError::new_err("Invalid issuer"));
                }
            }
            Err(_) => return Err(errors::InvalidIssuerError::new_err("Invalid issuer")),
        }
    }

    if options.validate_aud {
        let aud_claim = claims.get_item("aud").ok().flatten();
        // PyJWT treats a falsy aud claim (None/False/0/""/[]) as absent:
        // it passes when no audience is expected, and raises
        // MissingRequiredClaim when one is. `is_truthy()` is exactly
        // PyObject_IsTrue, i.e. Python truthiness; on the (practically
        // unreachable) __bool__ error we treat the claim as truthy, which
        // routes it to the audience-matching arm below.
        match (aud_claim, options.aud.as_ref()) {
            (Some(val), None) => {
                if val.is_truthy().unwrap_or(true) {
                    return Err(errors::InvalidAudienceError::new_err("Invalid audience"));
                }
            }
            (None, Some(_)) => return Err(errors::missing_required_claim("aud")),
            (Some(val), Some(_)) if !val.is_truthy().unwrap_or(true) => {
                return Err(errors::missing_required_claim("aud"));
            }
            (Some(val), Some(expected)) => {
                if !audience_matches_py(&val, expected) {
                    return Err(errors::InvalidAudienceError::new_err("Invalid audience"));
                }
            }
            (None, None) => (),
        }
    }

    // jti validates last: PyJWT checks it after the time/iss/aud/sub rules,
    // so a token with several bad claims reports the earlier error — the
    // Python layer (_validate_claims) orders jti last as well, and the two
    // layers must agree on which error wins.
    if decode_val.validate_jti {
        if let Ok(Some(val)) = claims.get_item("jti") {
            if !val.is_instance_of::<PyString>() {
                return Err(errors::InvalidJTIError::new_err("JWT ID must be a string"));
            }
        }
    }

    Ok(())
}
