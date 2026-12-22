use std::fmt::{self, Write as _};

const IEC_UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        if end > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

struct DisplayBytes(u64);

impl fmt::Display for DisplayBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = StackBuf::<64>::new();
        write_magnitude(&mut buf, u128::from(self.0))?;
        f.pad(buf.as_str())
    }
}

struct DisplaySignedBytes(i128);

impl fmt::Display for DisplaySignedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = StackBuf::<64>::new();
        if self.0 < 0 {
            buf.write_str("-")?;
        }
        write_magnitude(&mut buf, self.0.unsigned_abs())?;
        f.pad(buf.as_str())
    }
}

/// Returns a zero-allocation [`fmt::Display`] wrapper for a byte count using vnstat-aligned IEC
/// binary units (1024 base). Supports width and alignment specifiers such as `{:>11}`.
pub fn display_bytes(bytes: u64) -> impl fmt::Display {
    DisplayBytes(bytes)
}

/// Returns a zero-allocation [`fmt::Display`] wrapper for a signed byte count using the same IEC
/// units. Negative values keep the minus sign. Supports width and alignment specifiers.
pub fn display_signed_bytes(bytes: i128) -> impl fmt::Display {
    DisplaySignedBytes(bytes)
}

/// Formats a byte count using vnstat-aligned IEC binary units (1024 base).
pub fn format_bytes(bytes: u64) -> String {
    display_bytes(bytes).to_string()
}

/// Formats a signed byte count with the same IEC units. A negative value keeps the minus sign.
pub fn format_signed_bytes(bytes: i128) -> String {
    display_signed_bytes(bytes).to_string()
}

fn write_magnitude(out: &mut impl fmt::Write, bytes: u128) -> fmt::Result {
    if bytes < 1024 {
        return write!(out, "{bytes} B");
    }

    let mut value = bytes as f64 / 1024.0;
    let mut unit_idx = 0;
    while value >= 1024.0 && unit_idx + 1 < IEC_UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }

    write!(out, "{value:.2} {}", IEC_UNITS[unit_idx])
}

/// Formats a daily byte rate using vnstat-aligned IEC binary units per day.
pub fn format_rate_per_day(bytes_per_day: f64) -> String {
    if !bytes_per_day.is_finite() || bytes_per_day <= 0.0 {
        return "0 B/d".to_string();
    }
    if bytes_per_day < 1024.0 {
        return format!("{bytes_per_day:.0} B/d");
    }

    let mut value = bytes_per_day / 1024.0;
    let mut unit_idx = 0;
    while value >= 1024.0 && unit_idx + 1 < IEC_UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }

    format!("{value:.2} {}/d", IEC_UNITS[unit_idx])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_in_iec_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.00 KiB");
        assert_eq!(format_bytes(1536), "1.50 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(format_bytes(1024_u64.pow(4)), "1.00 TiB");
        assert_eq!(format_bytes(1024_u64.pow(5)), "1.00 PiB");
        assert_eq!(format_bytes(u64::MAX), "16.00 EiB");
    }

    #[test]
    fn formats_signed_bytes_with_iec_units_and_a_minus_sign() {
        assert_eq!(format_signed_bytes(0), "0 B");
        assert_eq!(format_signed_bytes(512), "512 B");
        assert_eq!(format_signed_bytes(-1), "-1 B");
        assert_eq!(format_signed_bytes(-2048), "-2.00 KiB");
        assert_eq!(format_signed_bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(format_signed_bytes(i128::from(u64::MAX)), "16.00 EiB");
    }

    #[test]
    fn formats_daily_rates_in_iec_units() {
        assert_eq!(format_rate_per_day(-5.0), "0 B/d");
        assert_eq!(format_rate_per_day(f64::NAN), "0 B/d");
        assert_eq!(format_rate_per_day(f64::INFINITY), "0 B/d");
        assert_eq!(format_rate_per_day(0.0), "0 B/d");
        assert_eq!(format_rate_per_day(500.0), "500 B/d");
        assert_eq!(format_rate_per_day(2048.0), "2.00 KiB/d");
        assert_eq!(
            format_rate_per_day(19.65 * 1024.0_f64.powi(3)),
            "19.65 GiB/d"
        );
    }

    #[test]
    fn display_bytes_supports_right_aligned_padding() {
        let cases = [
            (0_u64, "        0 B"),
            (1, "        1 B"),
            (512, "      512 B"),
            (1023, "     1023 B"),
            (1024, "   1.00 KiB"),
            (1536, "   1.50 KiB"),
            (1024 * 1024, "   1.00 MiB"),
            (1024 * 1024 * 1024, "   1.00 GiB"),
            (1024_u64.pow(4), "   1.00 TiB"),
            (1024_u64.pow(5), "   1.00 PiB"),
            (u64::MAX, "  16.00 EiB"),
        ];
        for (value, expected) in cases {
            assert_eq!(format!("{:>11}", display_bytes(value)), expected);
            assert_eq!(
                format!("{:>11}", display_bytes(value)),
                format!("{:>11}", format_bytes(value)),
            );
        }
    }

    #[test]
    fn display_signed_bytes_supports_right_aligned_padding() {
        let cases = [
            (0_i128, "        0 B"),
            (512, "      512 B"),
            (-1, "       -1 B"),
            (-1023, "    -1023 B"),
            (-2048, "  -2.00 KiB"),
            (-1024 * 1024 * 1024, "  -1.00 GiB"),
            (i128::from(u64::MAX), "  16.00 EiB"),
            (-i128::from(u64::MAX), " -16.00 EiB"),
        ];
        for (value, expected) in cases {
            assert_eq!(format!("{:>11}", display_signed_bytes(value)), expected);
            assert_eq!(
                format!("{:>11}", display_signed_bytes(value)),
                format!("{:>11}", format_signed_bytes(value)),
            );
        }
        // Extreme i128::MIN must not fail formatting or overflow the stack buffer.
        assert_eq!(
            format!("{:>11}", display_signed_bytes(i128::MIN)),
            format!("{:>11}", format_signed_bytes(i128::MIN)),
        );
    }
}
