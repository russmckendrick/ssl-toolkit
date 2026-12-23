//! The overall grade

use super::CheckStatus;
use serde::{Deserialize, Serialize};

/// Overall grade for the SSL/TLS configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grade {
    APlus,
    A,
    AMinus,
    BPlus,
    B,
    BMinus,
    CPlus,
    C,
    CMinus,
    D,
    F,
}

impl Grade {
    /// Get the display string for this grade
    pub fn as_str(&self) -> &'static str {
        match self {
            Grade::APlus => "A+",
            Grade::A => "A",
            Grade::AMinus => "A-",
            Grade::BPlus => "B+",
            Grade::B => "B",
            Grade::BMinus => "B-",
            Grade::CPlus => "C+",
            Grade::C => "C",
            Grade::CMinus => "C-",
            Grade::D => "D",
            Grade::F => "F",
        }
    }

    /// Read a grade as written, such as "B+"
    pub fn parse(text: &str) -> Option<Self> {
        use Grade::*;
        [APlus, A, AMinus, BPlus, B, BMinus, CPlus, C, CMinus, D, F]
            .into_iter()
            .find(|g| g.as_str().eq_ignore_ascii_case(text.trim()))
    }

    /// Whether this grade is good, worth a look, or bad
    pub fn status(self) -> CheckStatus {
        match self {
            Grade::APlus | Grade::A | Grade::AMinus => CheckStatus::Pass,
            Grade::D | Grade::F => CheckStatus::Fail,
            _ => CheckStatus::Warning,
        }
    }

    /// Calculate grade from a score (0-100)
    pub fn from_score(score: u32) -> Self {
        match score {
            98..=100 => Grade::APlus,
            93..=97 => Grade::A,
            90..=92 => Grade::AMinus,
            87..=89 => Grade::BPlus,
            83..=86 => Grade::B,
            80..=82 => Grade::BMinus,
            77..=79 => Grade::CPlus,
            73..=76 => Grade::C,
            70..=72 => Grade::CMinus,
            60..=69 => Grade::D,
            _ => Grade::F,
        }
    }
}

impl std::fmt::Display for Grade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}
