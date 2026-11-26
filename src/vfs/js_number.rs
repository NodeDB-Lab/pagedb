//! Exact conversion of a JavaScript `number` that holds a whole value to `u64`.

const MANTISSA_BITS: u32 = 52;
const MANTISSA_MASK: u64 = (1 << MANTISSA_BITS) - 1;
const IMPLICIT_BIT: u64 = 1 << MANTISSA_BITS;
const EXPONENT_MASK: u64 = 0x7ff;
/// Biased exponent (1023 + 52) of a value in `[2^52, 2^53)`, whose mantissa is the integer itself.
const EXPONENT_OF_MANTISSA_INTEGER: u64 = 1075;

/// Convert a finite, non-negative, whole `f64` to `u64` by reading its bits.
///
/// Returns `None` for a negative sign, a fractional value, or a value at or
/// above `2^53`. Exactly one `u64` represents every accepted input.
pub(crate) fn whole_f64_to_u64(n: f64) -> Option<u64> {
    let bits = n.to_bits();
    if n.is_sign_negative() && bits & !(1 << 63) != 0 {
        return None;
    }
    let biased = (bits >> MANTISSA_BITS) & EXPONENT_MASK;
    let fraction = bits & MANTISSA_MASK;
    if biased == 0 {
        return (fraction == 0).then_some(0);
    }
    let shift = u32::try_from(EXPONENT_OF_MANTISSA_INTEGER.checked_sub(biased)?).ok()?;
    // A shift past the mantissa width drops set bits, so the value is fractional.
    if shift > MANTISSA_BITS {
        return None;
    }
    let mantissa = fraction | IMPLICIT_BIT;
    let whole = mantissa >> shift;
    (whole << shift == mantissa).then_some(whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_values_convert_exactly() {
        assert_eq!(whole_f64_to_u64(0.0), Some(0));
        assert_eq!(whole_f64_to_u64(1.0), Some(1));
        assert_eq!(whole_f64_to_u64(4096.0), Some(4096));
        assert_eq!(
            whole_f64_to_u64(9_007_199_254_740_991.0),
            Some(9_007_199_254_740_991)
        );
    }

    #[test]
    fn fractional_negative_and_huge_values_are_refused() {
        assert_eq!(whole_f64_to_u64(0.5), None);
        assert_eq!(whole_f64_to_u64(1.5), None);
        assert_eq!(whole_f64_to_u64(-1.0), None);
        assert_eq!(whole_f64_to_u64(9_007_199_254_740_992.0), None);
        assert_eq!(whole_f64_to_u64(f64::INFINITY), None);
        assert_eq!(whole_f64_to_u64(f64::NAN), None);
    }
}
