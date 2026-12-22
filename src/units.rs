const IEC_UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

/// Formats a byte count using vnstat-aligned IEC binary units (1024 base).
pub fn format_bytes(bytes: u64) -> String {
    format_magnitude(u128::from(bytes))
}

/// Formats a signed byte count with the same IEC units. A negative value keeps the minus sign.
pub fn format_signed_bytes(bytes: i128) -> String {
    if bytes < 0 {
        format!("-{}", format_magnitude(bytes.unsigned_abs()))
    } else {
        format_magnitude(bytes.unsigned_abs())
    }
}

fn format_magnitude(bytes: u128) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let (formatted, unit) = format_scaled_iec(bytes as f64);
    format!("{formatted} {unit}")
}

/// Formats a daily byte rate using vnstat-aligned IEC binary units per day.
pub fn format_rate_per_day(bytes_per_day: f64) -> String {
    format_rate(bytes_per_day, "/d")
}

/// Formats a per-second byte rate using vnstat-aligned IEC binary units per second.
pub fn format_rate_per_sec(bytes_per_sec: f64) -> String {
    format_rate(bytes_per_sec, "/s")
}

fn format_rate(bytes_per_unit: f64, suffix: &str) -> String {
    if !bytes_per_unit.is_finite() || bytes_per_unit <= 0.0 {
        return format!("0 B{suffix}");
    }
    if bytes_per_unit < 1024.0 {
        let rounded = format!("{bytes_per_unit:.0}");
        if rounded != "1024" {
            return format!("{rounded} B{suffix}");
        }
    }

    let (formatted, unit) = format_scaled_iec(bytes_per_unit);
    format!("{formatted} {unit}{suffix}")
}

fn format_scaled_iec(bytes: f64) -> (String, &'static str) {
    let mut value = bytes / 1024.0;
    let mut unit_idx = 0;
    while value >= 1024.0 && unit_idx + 1 < IEC_UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }

    let formatted = format!("{value:.2}");
    if formatted == "1024.00" && unit_idx + 1 < IEC_UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
        return (format!("{value:.2}"), IEC_UNITS[unit_idx]);
    }

    (formatted, IEC_UNITS[unit_idx])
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
        assert_eq!(format_bytes(1_048_570), "1023.99 KiB");
        assert_eq!(format_bytes(1_048_575), "1.00 MiB");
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
        assert_eq!(format_signed_bytes(-1_048_570), "-1023.99 KiB");
        assert_eq!(format_signed_bytes(-1_048_575), "-1.00 MiB");
        assert_eq!(format_signed_bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(format_signed_bytes(i128::from(u64::MAX)), "16.00 EiB");
        assert_eq!(format_signed_bytes(1024_i128.pow(7)), "1024.00 EiB");
    }

    #[test]
    fn formats_daily_rates_in_iec_units() {
        assert_eq!(format_rate_per_day(-5.0), "0 B/d");
        assert_eq!(format_rate_per_day(f64::NAN), "0 B/d");
        assert_eq!(format_rate_per_day(f64::INFINITY), "0 B/d");
        assert_eq!(format_rate_per_day(0.0), "0 B/d");
        assert_eq!(format_rate_per_day(500.0), "500 B/d");
        assert_eq!(format_rate_per_day(1023.4), "1023 B/d");
        assert_eq!(format_rate_per_day(1023.6), "1.00 KiB/d");
        assert_eq!(format_rate_per_day(2048.0), "2.00 KiB/d");
        assert_eq!(format_rate_per_day(1_048_575.0), "1.00 MiB/d");
        assert_eq!(
            format_rate_per_day(19.65 * 1024.0_f64.powi(3)),
            "19.65 GiB/d"
        );
        assert_eq!(format_rate_per_day(1024.0_f64.powi(7)), "1024.00 EiB/d");
    }

    #[test]
    fn formats_per_second_rates_in_iec_units() {
        assert_eq!(format_rate_per_sec(-5.0), "0 B/s");
        assert_eq!(format_rate_per_sec(f64::NAN), "0 B/s");
        assert_eq!(format_rate_per_sec(f64::INFINITY), "0 B/s");
        assert_eq!(format_rate_per_sec(0.0), "0 B/s");
        assert_eq!(format_rate_per_sec(500.0), "500 B/s");
        assert_eq!(format_rate_per_sec(1023.4), "1023 B/s");
        assert_eq!(format_rate_per_sec(1023.6), "1.00 KiB/s");
        assert_eq!(format_rate_per_sec(2048.0), "2.00 KiB/s");
        assert_eq!(format_rate_per_sec(1_048_575.0), "1.00 MiB/s");
        assert_eq!(format_rate_per_sec(2.5 * 1024.0_f64.powi(3)), "2.50 GiB/s");
        assert_eq!(format_rate_per_sec(1024.0_f64.powi(4)), "1.00 TiB/s");
    }
}
