use aegis_core::{AlertSeverity, ThreatCategory};

/// Lightweight rule definition mirroring YARA semantics for zero-C++ default builds.
#[derive(Debug, Clone)]
pub struct HeuristicRule {
    pub name: &'static str,
    pub description: &'static str,
    pub category: ThreatCategory,
    pub severity: AlertSeverity,
    pub patterns: &'static [&'static str],
    /// Minimum distinct patterns that must match (case-insensitive ASCII).
    pub min_matches: usize,
}

pub struct RuleMatch {
    pub rule_name: String,
    pub description: String,
    pub category: ThreatCategory,
    pub severity: AlertSeverity,
}

/// Built-in adversarial & EICAR rules modeled on LOLBin / reverse-shell / ransomware artifacts.
pub fn builtin_rules() -> Vec<HeuristicRule> {
    vec![
        HeuristicRule {
            name: "LOLBIN_PowerShell_Encoded",
            description: "Encoded PowerShell invocation commonly used by stagers",
            category: ThreatCategory::LolBinAbuse,
            severity: AlertSeverity::High,
            patterns: &["powershell", "-enc", "-encodedcommand", "frombase64string", "bypass"],
            min_matches: 2,
        },
        HeuristicRule {
            name: "LOLBIN_Certutil_Download",
            description: "Certutil abused for remote payload download/decode",
            category: ThreatCategory::LolBinAbuse,
            severity: AlertSeverity::High,
            patterns: &["certutil", "-urlcache", "-split", "-decode"],
            min_matches: 2,
        },
        HeuristicRule {
            name: "SHELL_Reverse_Tcp_Artifact",
            description: "Reverse-shell command sequence detected",
            category: ThreatCategory::ReverseShell,
            severity: AlertSeverity::Critical,
            patterns: &["/bin/sh -i", "/dev/tcp/", "nc -e", "ncat -e", "bash -i >&"],
            min_matches: 1,
        },
        HeuristicRule {
            name: "CRED_Lsass_Dump_Indicator",
            description: "Indicators associated with credential dumping tools",
            category: ThreatCategory::CredentialAccess,
            severity: AlertSeverity::Critical,
            patterns: &["sekurlsa::", "lsadump::", "minidumpwritedump", "mimikatz"],
            min_matches: 1,
        },
        HeuristicRule {
            name: "SCRIPT_Dropper_Chain",
            description: "Script download-and-execute cradle pattern",
            category: ThreatCategory::SuspiciousScript,
            severity: AlertSeverity::High,
            patterns: &["curl ", "wget ", "| sh", "| bash", "mshta ", "wscript.shell"],
            min_matches: 2,
        },
    ]
}

/// Construct EICAR prefix dynamically so AV engines do not flag the source file itself.
pub fn is_eicar_payload(data: &[u8]) -> bool {
    const P1: &str = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    const P2: &str = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut marker = String::with_capacity(P1.len() + P2.len());
    marker.push_str(P1);
    marker.push_str(P2);
    data.windows(marker.len())
        .any(|w| w == marker.as_bytes())
}

pub fn scan_preview_rules(data: &[u8], rules: &[HeuristicRule]) -> Vec<RuleMatch> {
    let mut matches = Vec::new();
    if is_eicar_payload(data) {
        matches.push(RuleMatch {
            rule_name: "EICAR_Standard_Test_File".to_string(),
            description: "Harmless EICAR antivirus verification test signature".to_string(),
            category: ThreatCategory::EicarTest,
            severity: AlertSeverity::Critical,
        });
    }

    let lower = String::from_utf8_lossy(data).to_ascii_lowercase();
    for rule in rules {
        let mut hits = 0usize;
        for pat in rule.patterns {
            if lower.contains(pat) {
                hits += 1;
            }
        }
        if hits >= rule.min_matches {
            matches.push(RuleMatch {
                rule_name: rule.name.to_string(),
                description: rule.description.to_string(),
                category: rule.category,
                severity: rule.severity,
            });
        }
    }
    matches
}

#[cfg(feature = "yara")]
pub mod yara_backend {
    use anyhow::Result;
    use std::path::Path;

    pub struct YaraEngine {
        rules: yara_x::Rules,
    }

    impl YaraEngine {
        pub fn compile_source(source: &str) -> Result<Self> {
            let mut compiler = yara_x::Compiler::new();
            compiler.add_source(source)?;
            Ok(Self {
                rules: compiler.build(),
            })
        }

        pub fn scan_bytes(&self, data: &[u8]) -> Result<Vec<String>> {
            let mut scanner = yara_x::Scanner::new(&self.rules);
            let results = scanner.scan(data)?;
            Ok(results
                .matching_rules()
                .map(|r| r.identifier().to_string())
                .collect())
        }

        pub fn scan_file(&self, path: &Path) -> Result<Vec<String>> {
            let mut scanner = yara_x::Scanner::new(&self.rules);
            let results = scanner.scan_file(path)?;
            Ok(results
                .matching_rules()
                .map(|r| r.identifier().to_string())
                .collect())
        }
    }
}
