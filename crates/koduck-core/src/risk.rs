//! Score de risque : une note par axe (pire constat de l'axe), note globale = pire axe.
//! Pas de moyenne : elle cacherait un axe catastrophique derrière quatre bons.

use crate::policy::{NOT_PROTECTED, RULES_VERSION};
use crate::types::{Axis, Finding, Grade};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskReport {
    pub overall: Grade,
    pub axes: BTreeMap<Axis, Grade>,
    pub findings: Vec<Finding>,
    pub not_protected: Vec<String>,
    pub rules_version: String,
}

pub fn score(findings: &[Finding]) -> RiskReport {
    let mut axes = BTreeMap::new();
    for a in Axis::ALL {
        let g = findings.iter().filter(|f| f.axis == a).map(|f| f.grade).max().unwrap_or(Grade::A);
        axes.insert(a, g);
    }
    let overall = axes.values().copied().max().unwrap_or(Grade::A);
    RiskReport {
        overall,
        axes,
        findings: findings.to_vec(),
        not_protected: NOT_PROTECTED.iter().map(|s| s.to_string()).collect(),
        rules_version: RULES_VERSION.into(),
    }
}

impl RiskReport {
    /// Bandeau compact, tel qu'affiché au-dessus du silo et par `koduck silo list`.
    pub fn banner(&self) -> String {
        let axes: Vec<String> = self.axes.iter().map(|(a, g)| format!("{} {}", a.label(), g.letter())).collect();
        let mut out = format!("NOTE {}  ·  {}\n", self.overall.letter(), axes.join(" · "));
        for f in self.findings.iter().filter(|f| f.grade > Grade::A) {
            out.push_str(&format!("  {} {} [{}] : {}\n", f.axis.label(), f.grade.letter(), f.rule, f.fact));
        }
        out.push_str(&format!("  Non protégé : {}.\n", self.not_protected.join(" ; ")));
        out
    }

    /// Tableau détaillé (`koduck silo risk`).
    pub fn table(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Note globale : {} (pire axe ; règles {})\n\n", self.overall.letter(), self.rules_version));
        for (a, g) in &self.axes {
            out.push_str(&format!("{:<10} {}\n", a.label(), g.letter()));
            for f in self.findings.iter().filter(|f| f.axis == *a) {
                out.push_str(&format!(
                    "    {} {:<18} {}\n      → {}{}\n",
                    f.grade.letter(),
                    f.rule,
                    f.fact,
                    f.consequence,
                    if f.blocking { "  (bloquant)" } else { "" }
                ));
                if let Some(r) = &f.remedy {
                    out.push_str(&format!("      Que faire : {r}\n"));
                }
            }
        }
        out.push_str("\nCe que ce score ne mesure pas :\n");
        for s in &self.not_protected {
            out.push_str(&format!("  - {s}\n"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(axis: Axis, grade: Grade) -> Finding {
        Finding { rule: "T".into(), axis, grade, blocking: false, fact: "x".into(), consequence: "y".into(), remedy: None }
    }

    #[test]
    fn overall_is_worst_axis() {
        let r = score(&[f(Axis::Reseau, Grade::B), f(Axis::Empreinte, Grade::D), f(Axis::Empreinte, Grade::B)]);
        assert_eq!(r.overall, Grade::D);
        assert_eq!(r.axes[&Axis::Empreinte], Grade::D);
        assert_eq!(r.axes[&Axis::Hote], Grade::A);
    }

    #[test]
    fn not_protected_always_listed() {
        let r = score(&[]);
        assert_eq!(r.overall, Grade::A);
        assert!(r.banner().contains("Non protégé"));
    }
}
