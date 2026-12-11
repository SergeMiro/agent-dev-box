//! Loose version comparison good enough for semver, PEP 440 release numbers and Cargo versions.

use std::cmp::Ordering;

fn split(v: &str) -> (Vec<Seg>, Option<String>) {
    let v = v.trim().trim_start_matches(['v', 'V', '=']);
    let v = v.split('+').next().unwrap_or(v);
    let (main, pre) = match v.find('-') {
        Some(i) => (&v[..i], Some(v[i + 1..].to_string())),
        None => (v, None),
    };
    let segs = main
        .split('.')
        .map(|s| match s.parse::<u64>() {
            Ok(n) => Seg::Num(n),
            Err(_) => Seg::Str(s.to_string()),
        })
        .collect();
    (segs, pre)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Seg {
    Num(u64),
    Str(String),
}

pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (sa, pa) = split(a);
    let (sb, pb) = split(b);
    let n = sa.len().max(sb.len());
    for i in 0..n {
        let x = sa.get(i).unwrap_or(&Seg::Num(0));
        let y = sb.get(i).unwrap_or(&Seg::Num(0));
        match x.cmp(y) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => x.cmp(&y),
    }
}

/// Major component, for "is this a breaking upgrade" hints.
pub fn major(v: &str) -> u64 {
    match split(v).0.first() {
        Some(Seg::Num(n)) => *n,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn compares() {
        assert_eq!(cmp_versions("4.17.20", "4.17.21"), Less);
        assert_eq!(cmp_versions("1.10.0", "1.9.9"), Greater);
        assert_eq!(cmp_versions("1.0", "1.0.0"), Equal);
        assert_eq!(cmp_versions("1.0.0-rc1", "1.0.0"), Less);
        assert_eq!(cmp_versions("v2.0.0", "1.99"), Greater);
        assert_eq!(major("4.17.21"), 4);
    }
}
