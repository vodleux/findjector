use serde::Deserialize;

use crate::intel::version::{Version, VersionScheme};

#[derive(Debug, Clone, Deserialize)]
pub struct EolResponse {
    #[serde(default)]
    pub result: EolResult,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EolResult {
    #[serde(default)]
    pub releases: Vec<EolRelease>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EolRelease {
    pub name: String,
    #[serde(rename = "isEol", default)]
    pub is_eol: bool,
    #[serde(rename = "eolFrom", default)]
    pub eol_from: Option<String>,
    #[serde(default)]
    pub latest: Option<EolLatest>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EolLatest {
    pub name: String,
}

fn is_prefix(cycle: &Version, version: &Version) -> bool {
    cycle.component_count() <= version.component_count()
        && cycle
            .numbers()
            .iter()
            .zip(version.numbers())
            .all(|(left, right)| left == right)
}

pub fn match_cycle<'a>(releases: &'a [EolRelease], version: &Version) -> Option<&'a EolRelease> {
    releases
        .iter()
        .filter_map(|release| {
            let cycle = Version::parse(&release.name, VersionScheme::Generic)?;
            is_prefix(&cycle, version).then_some((cycle.component_count(), release))
        })
        .max_by_key(|(components, _)| *components)
        .map(|(_, release)| release)
}

pub fn is_behind(release: &EolRelease, version: &Version, scheme: VersionScheme) -> bool {
    release
        .latest
        .as_ref()
        .and_then(|latest| Version::parse(&latest.name, scheme))
        .is_some_and(|latest| *version < latest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn releases() -> Vec<EolRelease> {
        let body = r#"{"result":{"releases":[
            {"name":"8.10","isEol":false,"latest":{"name":"8.10.2"}},
            {"name":"8.1","isEol":true,"eolFrom":"2025-12-31","latest":{"name":"8.1.31"}},
            {"name":"7.4","isEol":true,"eolFrom":"2022-11-28","latest":{"name":"7.4.33"}}
        ]}}"#;
        serde_json::from_str::<EolResponse>(body)
            .unwrap()
            .result
            .releases
    }

    fn generic(text: &str) -> Version {
        Version::parse(text, VersionScheme::Generic).unwrap()
    }

    #[test]
    fn cycles_match_by_components_not_string_prefix() {
        let releases = releases();
        let matched = match_cycle(&releases, &generic("8.10.1")).unwrap();
        assert_eq!(matched.name, "8.10");
        let matched = match_cycle(&releases, &generic("8.1.29")).unwrap();
        assert_eq!(matched.name, "8.1");
        assert!(matched.is_eol);
        assert!(match_cycle(&releases, &generic("9.0.0")).is_none());
    }

    #[test]
    fn latest_patch_comparison_uses_versions() {
        let releases = releases();
        let cycle = match_cycle(&releases, &generic("7.4.3")).unwrap();
        assert!(is_behind(cycle, &generic("7.4.3"), VersionScheme::Generic));
        assert!(!is_behind(
            cycle,
            &generic("7.4.33"),
            VersionScheme::Generic
        ));
    }
}
