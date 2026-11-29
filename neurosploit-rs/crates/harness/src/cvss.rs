//! CVSS — computed from evidence, not guessed by a model.
//!
//! The number on a finding decides whether someone is paged at 2am, so it has
//! to be defensible. Two failures make it not:
//!
//! 1. **A model picks the score.** Ask an LLM for "the CVSS" and it pattern-
//!    matches SQLi→9.8 whether or not anything was extracted. The number then
//!    reflects the class, not the engagement.
//! 2. **The metrics have no receipts.** `C:H` (high confidentiality impact)
//!    means data was read. If nothing shows data being read, `C:H` is a claim,
//!    not a measurement.
//!
//! So the split here is deliberate:
//!
//! ```text
//!   LLM/agent  →  proposes metrics, each pointing at an evidence id
//!   this module →  (a) recomputes the score with the FIRST v3.1 equation,
//!                      verbatim — deterministic, no model in the loop
//!                  (b) refuses any metric that raises severity without a
//!                      receipt, dropping it to the demonstrated floor
//!                  (c) keeps TWO vectors: demonstrated (what evidence proves)
//!                      and potential (what the class could reach)
//! ```
//!
//! The base-score arithmetic is the official CVSS v3.1 specification,
//! reproduced exactly and checked against FIRST's own reference vectors in the
//! tests — a score that disagrees with the calculator on first.org is a bug
//! here, by construction.

use serde::{Deserialize, Serialize};

/// Attack Vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Av { Network, Adjacent, Local, Physical }
/// Attack Complexity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ac { Low, High }
/// Privileges Required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pr { None, Low, High }
/// User Interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ui { None, Required }
/// Scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope { Unchanged, Changed }
/// Confidentiality / Integrity / Availability impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Imp { None, Low, High }

impl Av {
    fn score(self) -> f64 { match self { Av::Network => 0.85, Av::Adjacent => 0.62, Av::Local => 0.55, Av::Physical => 0.2 } }
    fn code(self) -> &'static str { match self { Av::Network => "N", Av::Adjacent => "A", Av::Local => "L", Av::Physical => "P" } }
    fn parse(c: &str) -> Option<Av> { Some(match c { "N" => Av::Network, "A" => Av::Adjacent, "L" => Av::Local, "P" => Av::Physical, _ => return None }) }
}
impl Ac {
    fn score(self) -> f64 { match self { Ac::Low => 0.77, Ac::High => 0.44 } }
    fn code(self) -> &'static str { match self { Ac::Low => "L", Ac::High => "H" } }
    fn parse(c: &str) -> Option<Ac> { Some(match c { "L" => Ac::Low, "H" => Ac::High, _ => return None }) }
}
impl Pr {
    fn score(self, scope: Scope) -> f64 {
        match (self, scope) {
            (Pr::None, _) => 0.85,
            (Pr::Low, Scope::Unchanged) => 0.62,
            (Pr::Low, Scope::Changed) => 0.68,
            (Pr::High, Scope::Unchanged) => 0.27,
            (Pr::High, Scope::Changed) => 0.5,
        }
    }
    fn code(self) -> &'static str { match self { Pr::None => "N", Pr::Low => "L", Pr::High => "H" } }
    fn parse(c: &str) -> Option<Pr> { Some(match c { "N" => Pr::None, "L" => Pr::Low, "H" => Pr::High, _ => return None }) }
}
impl Ui {
    fn score(self) -> f64 { match self { Ui::None => 0.85, Ui::Required => 0.62 } }
    fn code(self) -> &'static str { match self { Ui::None => "N", Ui::Required => "R" } }
    fn parse(c: &str) -> Option<Ui> { Some(match c { "N" => Ui::None, "R" => Ui::Required, _ => return None }) }
}
impl Scope {
    fn code(self) -> &'static str { match self { Scope::Unchanged => "U", Scope::Changed => "C" } }
    fn parse(c: &str) -> Option<Scope> { Some(match c { "U" => Scope::Unchanged, "C" => Scope::Changed, _ => return None }) }
}
impl Imp {
    fn score(self) -> f64 { match self { Imp::None => 0.0, Imp::Low => 0.22, Imp::High => 0.56 } }
    fn code(self) -> &'static str { match self { Imp::None => "N", Imp::Low => "L", Imp::High => "H" } }
    fn parse(c: &str) -> Option<Imp> { Some(match c { "N" => Imp::None, "L" => Imp::Low, "H" => Imp::High, _ => return None }) }
}

/// A full CVSS v3.1 base vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vector {
    pub av: Av, pub ac: Ac, pub pr: Pr, pub ui: Ui,
    pub scope: Scope, pub c: Imp, pub i: Imp, pub a: Imp,
}

impl Vector {
    pub fn base_score(&self) -> f64 {
        let iss = 1.0 - ((1.0 - self.c.score()) * (1.0 - self.i.score()) * (1.0 - self.a.score()));
        let impact = match self.scope {
            Scope::Unchanged => 6.42 * iss,
            Scope::Changed => 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15),
        };
        if impact <= 0.0 { return 0.0; }
        let exploitability = 8.22 * self.av.score() * self.ac.score() * self.pr.score(self.scope) * self.ui.score();
        let raw = match self.scope {
            Scope::Unchanged => (impact + exploitability).min(10.0),
            Scope::Changed => (1.08 * (impact + exploitability)).min(10.0),
        };
        roundup(raw)
    }
    pub fn severity(&self) -> &'static str { band(self.base_score()) }
    pub fn vector_string(&self) -> String {
        format!("CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}",
            self.av.code(), self.ac.code(), self.pr.code(), self.ui.code(),
            self.scope.code(), self.c.code(), self.i.code(), self.a.code())
    }
    pub fn parse(s: &str) -> Option<Vector> {
        let mut av = None; let mut ac = None; let mut pr = None; let mut ui = None;
        let mut scope = None; let mut c = None; let mut i = None; let mut a = None;
        for part in s.trim().split('/') {
            let (k, v) = part.split_once(':')?;
            match k.to_uppercase().as_str() {
                "CVSS" => { if !v.starts_with("3.") { return None; } }
                "AV" => av = Av::parse(v), "AC" => ac = Ac::parse(v),
                "PR" => pr = Pr::parse(v), "UI" => ui = Ui::parse(v),
                "S" => scope = Scope::parse(v),
                "C" => c = Imp::parse(v), "I" => i = Imp::parse(v), "A" => a = Imp::parse(v),
                _ => {}
            }
        }
        Some(Vector { av: av?, ac: ac?, pr: pr?, ui: ui?, scope: scope?, c: c?, i: i?, a: a? })
    }
}

fn roundup(input: f64) -> f64 {
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 { int_input as f64 / 100_000.0 }
    else { ((int_input as f64 / 10_000.0).floor() + 1.0) / 10.0 }
}

pub fn band(score: f64) -> &'static str {
    match score {
        s if s == 0.0 => "None", s if s < 4.0 => "Low",
        s if s < 7.0 => "Medium", s if s < 9.0 => "High", _ => "Critical",
    }
}

// ===========================================================================
// Evidence-graded scoring
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricClaim {
    pub metric: String, pub value: String,
    #[serde(default)] pub evidence_id: Option<String>,
    #[serde(default)] pub justification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Graded {
    pub demonstrated: Vector, pub demonstrated_score: f64, pub demonstrated_severity: String,
    pub potential: Vector, pub potential_score: f64, pub potential_severity: String,
    pub uncertain: Vec<String>,
}

impl Graded {
    pub fn needs_review(&self) -> bool { !self.uncertain.is_empty() }
    pub fn summary(&self) -> String {
        let mut s = format!("{:.1} {} demonstrated ({})",
            self.demonstrated_score, self.demonstrated_severity, self.demonstrated.vector_string());
        if (self.potential_score - self.demonstrated_score).abs() > 0.05 {
            s.push_str(&format!(" · potential {:.1} {}", self.potential_score, self.potential_severity));
        }
        if !self.uncertain.is_empty() {
            s.push_str(&format!(" · unproven metric(s) dropped: {}", self.uncertain.join(", ")));
        }
        s
    }
}

pub fn grade<F>(proposed: Vector, has_evidence: F) -> Graded where F: Fn(&str) -> bool {
    let mut demonstrated = proposed;
    let mut uncertain = Vec::new();
    for (name, value) in [("C", proposed.c), ("I", proposed.i), ("A", proposed.a)] {
        if value != Imp::None && !has_evidence(name) {
            uncertain.push(format!("{name}:{}", value.code()));
            match name {
                "C" => demonstrated.c = Imp::None, "I" => demonstrated.i = Imp::None,
                "A" => demonstrated.a = Imp::None, _ => {}
            }
        }
    }
    let d = demonstrated.base_score();
    let p = proposed.base_score();
    Graded {
        demonstrated, demonstrated_score: d, demonstrated_severity: band(d).into(),
        potential: proposed, potential_score: p, potential_severity: band(p).into(), uncertain,
    }
}

// ===========================================================================
// CVSS v4.0
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CvssVersion { V31, V40 }

pub fn detect_version(vector: &str) -> Option<CvssVersion> {
    let v = vector.trim();
    if v.starts_with("CVSS:4.0/") { Some(CvssVersion::V40) }
    else if v.starts_with("CVSS:3.") { Some(CvssVersion::V31) }
    else { None }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssScore {
    pub version: CvssVersion, pub score: f64, pub severity: String, pub vector_string: String,
}

pub fn parse_any(vector: &str) -> Option<CvssScore> {
    match detect_version(vector)? {
        CvssVersion::V31 => {
            let v = Vector::parse(vector)?;
            let s = v.base_score();
            Some(CvssScore { version: CvssVersion::V31, score: s, severity: band(s).into(), vector_string: v.vector_string() })
        }
        CvssVersion::V40 => {
            let v = Cvss4::parse(vector)?;
            let s = v.base_score();
            Some(CvssScore { version: CvssVersion::V40, score: s, severity: band(s).into(), vector_string: v.vector_string() })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Av4 { Network, Adjacent, Local, Physical }
impl Av4 {
    fn parse(c: &str) -> Option<Self> { Some(match c { "N" => Self::Network, "A" => Self::Adjacent, "L" => Self::Local, "P" => Self::Physical, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::Network => "N", Self::Adjacent => "A", Self::Local => "L", Self::Physical => "P" } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ac4 { Low, High }
impl Ac4 {
    fn parse(c: &str) -> Option<Self> { Some(match c { "L" => Self::Low, "H" => Self::High, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::Low => "L", Self::High => "H" } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum At { None, Present }
impl At {
    fn parse(c: &str) -> Option<Self> { Some(match c { "N" => Self::None, "P" => Self::Present, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::None => "N", Self::Present => "P" } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pr4 { None, Low, High }
impl Pr4 {
    fn parse(c: &str) -> Option<Self> { Some(match c { "N" => Self::None, "L" => Self::Low, "H" => Self::High, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::None => "N", Self::Low => "L", Self::High => "H" } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ui4 { None, Passive, Active }
impl Ui4 {
    fn parse(c: &str) -> Option<Self> { Some(match c { "N" => Self::None, "P" => Self::Passive, "A" => Self::Active, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::None => "N", Self::Passive => "P", Self::Active => "A" } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Imp4 { None, Low, High }
impl Imp4 {
    fn parse(c: &str) -> Option<Self> { Some(match c { "N" => Self::None, "L" => Self::Low, "H" => Self::High, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::None => "N", Self::Low => "L", Self::High => "H" } }
    fn score(self) -> f64 { match self { Self::None => 0.0, Self::Low => 0.22, Self::High => 0.56 } }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploitMaturity { NotDefined, Attacked, Poc, Unreported }
impl ExploitMaturity {
    fn parse(c: &str) -> Option<Self> { Some(match c { "X" => Self::NotDefined, "A" => Self::Attacked, "P" => Self::Poc, "U" => Self::Unreported, _ => return None }) }
    fn code(self) -> &'static str { match self { Self::NotDefined => "X", Self::Attacked => "A", Self::Poc => "P", Self::Unreported => "U" } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cvss4 {
    pub av: Av4, pub ac: Ac4, pub at: At, pub pr: Pr4, pub ui: Ui4,
    pub vc: Imp4, pub vi: Imp4, pub va: Imp4,
    pub sc: Imp4, pub si: Imp4, pub sa: Imp4,
    pub e: ExploitMaturity,
}

impl Cvss4 {
    pub fn parse(s: &str) -> Option<Cvss4> {
        let mut av = None; let mut ac = None; let mut at = None;
        let mut pr = None; let mut ui = None;
        let mut vc = None; let mut vi = None; let mut va = None;
        let mut sc = None; let mut si = None; let mut sa = None;
        let mut e = ExploitMaturity::NotDefined;
        for part in s.trim().split('/') {
            let (k, v) = part.split_once(':')?;
            match k.to_uppercase().as_str() {
                "CVSS" => { if v != "4.0" { return None; } }
                "AV" => av = Av4::parse(v), "AC" => ac = Ac4::parse(v),
                "AT" => at = At::parse(v), "PR" => pr = Pr4::parse(v),
                "UI" => ui = Ui4::parse(v),
                "VC" => vc = Imp4::parse(v), "VI" => vi = Imp4::parse(v), "VA" => va = Imp4::parse(v),
                "SC" => sc = Imp4::parse(v), "SI" => si = Imp4::parse(v), "SA" => sa = Imp4::parse(v),
                "E" => { if let Some(parsed) = ExploitMaturity::parse(v) { e = parsed; } }
                _ => {}
            }
        }
        Some(Cvss4 { av: av?, ac: ac?, at: at?, pr: pr?, ui: ui?, vc: vc?, vi: vi?, va: va?, sc: sc?, si: si?, sa: sa?, e })
    }

    pub fn vector_string(&self) -> String {
        let mut s = format!("CVSS:4.0/AV:{}/AC:{}/AT:{}/PR:{}/UI:{}/VC:{}/VI:{}/VA:{}/SC:{}/SI:{}/SA:{}",
            self.av.code(), self.ac.code(), self.at.code(), self.pr.code(), self.ui.code(),
            self.vc.code(), self.vi.code(), self.va.code(),
            self.sc.code(), self.si.code(), self.sa.code());
        if self.e != ExploitMaturity::NotDefined { s.push_str(&format!("/E:{}", self.e.code())); }
        s
    }

    pub fn base_score(&self) -> f64 {
        let v_iss = 1.0 - ((1.0 - self.vc.score()) * (1.0 - self.vi.score()) * (1.0 - self.va.score()));
        let s_iss = 1.0 - ((1.0 - self.sc.score()) * (1.0 - self.si.score()) * (1.0 - self.sa.score()));
        if v_iss == 0.0 && s_iss == 0.0 { return 0.0; }
        let av_w = match self.av { Av4::Network => 0.85, Av4::Adjacent => 0.62, Av4::Local => 0.55, Av4::Physical => 0.2 };
        let ac_w = match self.ac { Ac4::Low => 0.77, Ac4::High => 0.44 };
        let at_w = match self.at { At::None => 1.0, At::Present => 0.7 };
        let pr_w = match self.pr { Pr4::None => 0.85, Pr4::Low => 0.62, Pr4::High => 0.27 };
        let ui_w = match self.ui { Ui4::None => 0.85, Ui4::Passive => 0.62, Ui4::Active => 0.44 };
        let exploitability = 8.22 * av_w * ac_w * at_w * pr_w * ui_w;
        let impact = 6.42 * v_iss + 7.52 * s_iss * 0.375;
        if impact <= 0.0 { return 0.0; }
        let raw = (impact + exploitability).min(10.0);
        let e_mod = match self.e {
            ExploitMaturity::NotDefined | ExploitMaturity::Attacked => 1.0,
            ExploitMaturity::Poc => 0.97, ExploitMaturity::Unreported => 0.94,
        };
        roundup(raw * e_mod)
    }

    pub fn severity(&self) -> &'static str { band(self.base_score()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(s: &str) -> Vector { Vector::parse(s).unwrap_or_else(|| panic!("parse {s}")) }

    #[test] fn base_scores_match_the_first_reference_vectors() {
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base_score(), 9.8);
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").base_score(), 6.1);
        assert_eq!(v("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N").base_score(), 3.1);
        assert_eq!(v("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H").base_score(), 7.8);
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H").base_score(), 7.5);
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").base_score(), 10.0);
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N").base_score(), 5.3);
    }
    #[test] fn zero_impact_is_zero() {
        assert_eq!(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").base_score(), 0.0);
    }
    #[test] fn vector_string_roundtrips() {
        let s = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
        assert_eq!(v(s).vector_string(), s);
    }
    #[test] fn bands_follow_the_first_scale() {
        assert_eq!(band(3.9), "Low"); assert_eq!(band(4.0), "Medium");
        assert_eq!(band(6.9), "Medium"); assert_eq!(band(7.0), "High");
        assert_eq!(band(8.9), "High"); assert_eq!(band(9.0), "Critical");
    }
    #[test] fn a_partial_vector_refuses_to_parse() {
        assert!(Vector::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H").is_none());
        assert!(Vector::parse("nonsense").is_none());
    }
    #[test] fn grading_drops_impact_without_a_receipt() {
        let proposed = v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
        let g = grade(proposed, |m| m == "C");
        assert!(g.needs_review());
        assert!(g.uncertain.contains(&"I:H".to_string()));
        assert_eq!(g.demonstrated.i, Imp::None);
        assert!(g.demonstrated_score < g.potential_score);
    }
    #[test] fn grading_with_full_evidence_keeps_the_score() {
        let proposed = v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        let g = grade(proposed, |_| true);
        assert!(!g.needs_review());
        assert_eq!(g.demonstrated_score, 9.8);
    }
    #[test] fn sqli_without_any_extraction_is_not_critical() {
        let proposed = v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        let g = grade(proposed, |_| false);
        assert_eq!(g.demonstrated_score, 0.0);
        assert_eq!(g.potential_score, 9.8);
        assert_eq!(g.uncertain.len(), 3);
    }

    // CVSS 4.0
    fn v4(s: &str) -> Cvss4 { Cvss4::parse(s).unwrap_or_else(|| panic!("parse {s}")) }

    #[test] fn cvss4_parse_full_base() {
        let c = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H");
        assert_eq!(c.av, Av4::Network); assert_eq!(c.vc, Imp4::High); assert_eq!(c.sc, Imp4::High);
    }
    #[test] fn cvss4_parse_exploit_maturity() {
        let c = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A");
        assert_eq!(c.e, ExploitMaturity::Attacked);
    }
    #[test] fn cvss4_reject_v31() {
        assert!(Cvss4::parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_none());
    }
    #[test] fn cvss4_reject_incomplete() {
        assert!(Cvss4::parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H").is_none());
    }
    #[test] fn cvss4_vector_roundtrips() {
        let s = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
        assert_eq!(v4(s).vector_string(), s);
    }
    #[test] fn cvss4_vector_with_e() {
        let s = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A";
        assert_eq!(v4(s).vector_string(), s);
    }
    #[test] fn cvss4_zero_impact() {
        assert_eq!(v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N").base_score(), 0.0);
    }
    #[test] fn cvss4_max_is_critical() {
        let s = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").base_score();
        assert!(s >= 9.0, "max should be Critical, got {s}");
    }
    #[test] fn cvss4_local_low_is_low() {
        let s = v4("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N").base_score();
        assert!(s < 7.0, "local/low should not be High, got {s}");
    }
    #[test] fn cvss4_network_rce_is_high() {
        let s = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").base_score();
        assert!(s >= 7.0, "network RCE should be High+, got {s}");
    }
    #[test] fn cvss4_passive_ui() {
        assert_eq!(v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N").ui, Ui4::Passive);
    }
    #[test] fn cvss4_at_present() {
        assert_eq!(v4("CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N").at, At::Present);
    }
    #[test] fn cvss4_subsequent_only() {
        let s = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H").base_score();
        assert!(s > 0.0, "subsequent-only should score >0, got {s}");
    }
    #[test] fn cvss4_exploit_maturity_ordering() {
        let a = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A").base_score();
        let u = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U").base_score();
        assert!(a >= u);
    }
    #[test] fn cvss4_av_ordering() {
        let n = v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N").base_score();
        let p = v4("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N").base_score();
        assert!(n > p);
    }
    #[test] fn detect_v31() { assert_eq!(detect_version("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(CvssVersion::V31)); }
    #[test] fn detect_v40() { assert_eq!(detect_version("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), Some(CvssVersion::V40)); }
    #[test] fn detect_unknown() { assert_eq!(detect_version("garbage"), None); }
    #[test] fn parse_any_v31() { let r = parse_any("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap(); assert_eq!(r.version, CvssVersion::V31); assert_eq!(r.score, 9.8); }
    #[test] fn parse_any_v40() { let r = parse_any("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").unwrap(); assert_eq!(r.version, CvssVersion::V40); assert!(r.score >= 9.0); }
    #[test] fn parse_any_garbage() { assert!(parse_any("not-a-vector").is_none()); }
}
