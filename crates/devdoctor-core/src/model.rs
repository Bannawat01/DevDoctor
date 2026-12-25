use crate::catalog::FindingCode;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    Suspected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub title: String,
    pub component: String,
    pub explanation: String,
    pub evidence: Vec<String>,
    pub confidence: Confidence,
    pub recommendation: String,
    pub verified: bool,
}

pub(crate) struct FindingSpec<'a> {
    pub code: FindingCode,
    pub severity: Severity,
    pub title: &'a str,
    pub component: &'a str,
    pub explanation: &'a str,
    pub evidence: Vec<String>,
    pub confidence: Confidence,
    pub recommendation: &'a str,
}

impl Finding {
    pub(crate) fn new(spec: FindingSpec<'_>) -> Self {
        Self {
            code: spec.code.as_str().into(),
            severity: spec.severity,
            title: spec.title.into(),
            component: spec.component.into(),
            explanation: spec.explanation.into(),
            evidence: spec.evidence,
            confidence: spec.confidence,
            recommendation: spec.recommendation.into(),
            verified: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Project {
    pub path: String,
    pub name: String,
    pub stack: Vec<String>,
    pub files: Vec<String>,
    pub env_example: Vec<String>,
    pub compose_ports: Vec<u16>,
    pub compose_db_ports: Vec<u16>,
    pub database_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub project: Project,
    pub findings: Vec<Finding>,
}
