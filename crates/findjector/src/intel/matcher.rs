use crate::intel::cpe::{self, Field};
use crate::intel::nvd::{NvdConfiguration, NvdCpeMatch, NvdCve, NvdNode};
use crate::intel::version::{Version, VersionScheme};
use crate::messages;

const MAX_CONDITIONS: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchDetail {
    pub criteria: String,
    pub range: String,
    pub conditions: Vec<String>,
}

struct Bounds {
    start_including: Option<Version>,
    start_excluding: Option<Version>,
    end_including: Option<Version>,
    end_excluding: Option<Version>,
}

impl Bounds {
    fn parse(item: &NvdCpeMatch, scheme: VersionScheme) -> Option<Self> {
        let parse = |text: &Option<String>| -> Result<Option<Version>, ()> {
            match text {
                None => Ok(None),
                Some(value) => Version::parse(value, scheme).map(Some).ok_or(()),
            }
        };
        Some(Self {
            start_including: parse(&item.version_start_including).ok()?,
            start_excluding: parse(&item.version_start_excluding).ok()?,
            end_including: parse(&item.version_end_including).ok()?,
            end_excluding: parse(&item.version_end_excluding).ok()?,
        })
    }

    fn is_unbounded(&self) -> bool {
        self.start_including.is_none()
            && self.start_excluding.is_none()
            && self.end_including.is_none()
            && self.end_excluding.is_none()
    }

    fn contains(&self, version: &Version) -> bool {
        self.start_including
            .as_ref()
            .is_none_or(|start| version >= start)
            && self
                .start_excluding
                .as_ref()
                .is_none_or(|start| version > start)
            && self.end_including.as_ref().is_none_or(|end| version <= end)
            && self.end_excluding.as_ref().is_none_or(|end| version < end)
    }

    fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(start) = &self.start_including {
            parts.push(format!(">= {start}"));
        }
        if let Some(start) = &self.start_excluding {
            parts.push(format!("> {start}"));
        }
        if let Some(end) = &self.end_including {
            parts.push(format!("<= {end}"));
        }
        if let Some(end) = &self.end_excluding {
            parts.push(format!("< {end}"));
        }
        parts.join(", ")
    }
}

fn exact_version_text(cpe: &cpe::Cpe) -> Option<String> {
    let base = cpe.version.value()?;
    match cpe.update.value() {
        Some(update) => Some(format!("{base}-{update}")),
        None => Some(base.to_owned()),
    }
}

struct Target<'a> {
    vendor: &'a str,
    product: &'a str,
    version: &'a Version,
    scheme: VersionScheme,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    True,
    False,
    Unknown(Conditions),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Conditions {
    items: Vec<String>,
    detected_product: bool,
}

impl State {
    fn other_product(condition: String) -> Self {
        Self::Unknown(Conditions {
            items: vec![condition],
            detected_product: false,
        })
    }

    fn negate(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown(conditions) => Self::Unknown(Conditions {
                items: conditions
                    .items
                    .iter()
                    .map(|condition| messages::negated_condition(condition))
                    .collect(),
                ..conditions
            }),
        }
    }

    fn combine(states: Vec<Self>, conjunctive: bool) -> Self {
        let mut unknown: Vec<Conditions> = Vec::new();
        for state in states {
            match (state, conjunctive) {
                (Self::False, true) => return Self::False,
                (Self::True, false) => return Self::True,
                (Self::Unknown(conditions), _) => unknown.push(conditions),
                (Self::True | Self::False, _) => {}
            }
        }
        if unknown.is_empty() {
            return if conjunctive { Self::True } else { Self::False };
        }
        let detected_product = unknown.iter().any(|entry| entry.detected_product);
        if detected_product && !conjunctive {
            unknown.retain(|entry| entry.detected_product);
        }
        let mut items: Vec<String> = Vec::new();
        for item in unknown.into_iter().flat_map(|entry| entry.items) {
            if !items.contains(&item) {
                items.push(item);
            }
        }
        Self::Unknown(Conditions {
            items,
            detected_product,
        })
    }
}

fn is_conjunctive(operator: Option<&str>) -> bool {
    operator.is_some_and(|operator| operator.eq_ignore_ascii_case("AND"))
}

fn exact_range(parsed: &cpe::Cpe, item: &NvdCpeMatch, target: &Target<'_>) -> Option<String> {
    let text = exact_version_text(parsed)?;
    let listed = Version::parse(&text, target.scheme)?;
    if listed != *target.version {
        return None;
    }
    let bounds = Bounds::parse(item, target.scheme)?;
    if !bounds.contains(target.version) {
        return None;
    }
    Some(messages::match_exact(listed.as_str()))
}

fn range_match(parsed: &cpe::Cpe, item: &NvdCpeMatch, target: &Target<'_>) -> Option<String> {
    if !matches!(parsed.update, Field::Any | Field::NotApplicable) {
        return None;
    }
    let bounds = Bounds::parse(item, target.scheme)?;
    if bounds.is_unbounded() {
        return None;
    }
    bounds
        .contains(target.version)
        .then(|| messages::match_range(&bounds.describe()))
}

fn version_match(parsed: &cpe::Cpe, item: &NvdCpeMatch, target: &Target<'_>) -> Option<String> {
    match &parsed.version {
        Field::Value(_) => exact_range(parsed, item, target),
        Field::Any => range_match(parsed, item, target),
        Field::NotApplicable => None,
    }
}

fn is_target_product(parsed: &cpe::Cpe, target: &Target<'_>) -> bool {
    parsed.part == "a" && parsed.vendor == target.vendor && parsed.product == target.product
}

fn leaf_state(item: &NvdCpeMatch, target: &Target<'_>) -> State {
    let Some(parsed) = cpe::parse(&item.criteria) else {
        return State::other_product(item.criteria.clone());
    };
    if !is_target_product(&parsed, target) {
        return State::other_product(item.criteria.clone());
    }
    if version_match(&parsed, item, target).is_some() {
        return parsed.build.map_or(State::True, |build| {
            State::Unknown(Conditions {
                items: vec![messages::condition_build(&build)],
                detected_product: true,
            })
        });
    }
    let any_version = matches!(parsed.version, Field::Any)
        && Bounds::parse(item, target.scheme).is_some_and(|bounds| bounds.is_unbounded());
    if any_version {
        State::True
    } else {
        State::False
    }
}

fn node_state(node: &NvdNode, target: &Target<'_>) -> State {
    let states = node
        .cpe_match
        .iter()
        .map(|item| leaf_state(item, target))
        .collect();
    let state = State::combine(states, is_conjunctive(node.operator.as_deref()));
    if node.negate { state.negate() } else { state }
}

fn vulnerable_hit(
    configuration: &NvdConfiguration,
    target: &Target<'_>,
) -> Option<(String, String)> {
    configuration
        .nodes
        .iter()
        .filter(|node| !node.negate)
        .flat_map(|node| node.cpe_match.iter())
        .filter(|item| item.vulnerable)
        .filter_map(|item| {
            let parsed = cpe::parse(&item.criteria)?;
            if !is_target_product(&parsed, target) {
                return None;
            }
            let range = version_match(&parsed, item, target)?;
            Some((parsed.build.is_some(), item.criteria.clone(), range))
        })
        .min_by_key(|(specific, _, _)| *specific)
        .map(|(_, criteria, range)| (criteria, range))
}

fn limit_conditions(mut conditions: Vec<String>) -> Vec<String> {
    if conditions.len() > MAX_CONDITIONS {
        let hidden = conditions.len().saturating_sub(MAX_CONDITIONS);
        conditions.truncate(MAX_CONDITIONS);
        conditions.push(messages::more_conditions(hidden));
    }
    conditions
}

fn configuration_matches(
    configuration: &NvdConfiguration,
    target: &Target<'_>,
) -> Option<MatchDetail> {
    let (criteria, range) = vulnerable_hit(configuration, target)?;
    let states = configuration
        .nodes
        .iter()
        .map(|node| node_state(node, target))
        .collect();
    let conditions = match State::combine(states, is_conjunctive(configuration.operator.as_deref()))
    {
        State::True => Vec::new(),
        State::Unknown(conditions) => limit_conditions(conditions.items),
        State::False => return None,
    };
    Some(MatchDetail {
        criteria,
        range,
        conditions,
    })
}

pub fn match_cve(
    cve: &NvdCve,
    vendor: &str,
    product: &str,
    version: &Version,
    scheme: VersionScheme,
) -> Option<MatchDetail> {
    let target = Target {
        vendor,
        product,
        version,
        scheme,
    };
    let mut best: Option<MatchDetail> = None;
    for configuration in &cve.configurations {
        if let Some(detail) = configuration_matches(configuration, &target) {
            let unconditional = detail.conditions.is_empty();
            if best.is_none() || unconditional {
                best = Some(detail);
            }
            if unconditional {
                break;
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::nvd::NvdResponse;

    fn cve(configurations: &str) -> NvdCve {
        let body = format!(
            r#"{{"vulnerabilities":[{{"cve":{{"id":"CVE-2099-0001","configurations":{configurations}}}}}]}}"#
        );
        let parsed: NvdResponse = serde_json::from_str(&body).unwrap();
        parsed.vulnerabilities.into_iter().next().unwrap().cve
    }

    fn version(text: &str) -> Version {
        Version::parse(text, VersionScheme::Generic).unwrap()
    }

    fn matches(cve: &NvdCve, text: &str) -> bool {
        match_cve(cve, "php", "php", &version(text), VersionScheme::Generic).is_some()
    }

    #[test]
    fn ranges_use_numeric_version_comparison() {
        let entry = cve(
            r#"[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartIncluding":"8.1.0","versionEndExcluding":"8.1.29"}]}]}]"#,
        );
        assert!(matches(&entry, "8.1.0"));
        assert!(matches(&entry, "8.1.3"));
        assert!(matches(&entry, "8.1.28"));
        assert!(!matches(&entry, "8.1.29"));
        assert!(!matches(&entry, "8.1.100"));
        assert!(!matches(&entry, "8.0.30"));
    }

    #[test]
    fn exact_versions_and_update_fields_are_respected() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:8.3.0:rc1:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert!(matches(&entry, "7.4.3"));
        assert!(!matches(&entry, "7.4.33"));
        assert!(matches(&entry, "8.3.0-rc1"));
        assert!(!matches(&entry, "8.3.0"));
    }

    #[test]
    fn unbounded_wildcards_and_other_products_are_ignored() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:other:php:*:*:*:*:*:*:*:*","versionEndExcluding":"99"}]}]}]"#,
        );
        assert!(!matches(&entry, "7.4.3"));
    }

    #[test]
    fn non_vulnerable_entries_do_not_match_but_become_conditions() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"7.4.10"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]"#,
        );
        let detail = match_cve(
            &entry,
            "php",
            "php",
            &version("7.4.3"),
            VersionScheme::Generic,
        )
        .unwrap();
        assert_eq!(
            detail.conditions,
            vec!["cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"]
        );
        let negated = cve(
            r#"[{"nodes":[{"negate":true,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"9"}]}]}]"#,
        );
        assert!(!matches(&negated, "7.4.3"));
    }

    #[test]
    fn unparseable_bounds_never_produce_a_match() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"7.4.x-weird"}]}]}]"#,
        );
        assert!(!matches(&entry, "7.4.3"));
    }

    #[test]
    fn openssl_letter_releases_are_compared_correctly() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0.2","versionEndExcluding":"1.0.2zh"}]}]}]"#,
        );
        let check = |text: &str| {
            let parsed = Version::parse(text, VersionScheme::OpenSslLetter).unwrap();
            match_cve(
                &entry,
                "openssl",
                "openssl",
                &parsed,
                VersionScheme::OpenSslLetter,
            )
            .is_some()
        };
        assert!(check("1.0.2k"));
        assert!(check("1.0.2zg"));
        assert!(!check("1.0.2zh"));
        assert!(!check("1.1.1"));
    }

    fn detail(cve: &NvdCve, text: &str) -> Option<MatchDetail> {
        match_cve(cve, "php", "php", &version(text), VersionScheme::Generic)
    }

    #[test]
    fn exclusive_start_and_inclusive_end_are_honoured() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionStartExcluding":"7.4.0","versionEndIncluding":"7.4.10"}]}]}]"#,
        );
        assert!(!matches(&entry, "7.4.0"));
        assert!(matches(&entry, "7.4.1"));
        assert!(matches(&entry, "7.4.10"));
        assert!(!matches(&entry, "7.4.11"));
        assert_eq!(
            detail(&entry, "7.4.5").unwrap().range,
            "affected range > 7.4.0, <= 7.4.10"
        );
    }

    #[test]
    fn and_nodes_require_every_listed_product() {
        let entry = cve(
            r#"[{"nodes":[{"operator":"AND","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"},{"vulnerable":true,"criteria":"cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*","versionEndExcluding":"1"}]}]}]"#,
        );
        let found = detail(&entry, "7.4.3").unwrap();
        assert_eq!(
            found.conditions,
            vec!["cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*"]
        );
        let either = cve(
            r#"[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"},{"vulnerable":true,"criteria":"cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*","versionEndExcluding":"1"}]}]}]"#,
        );
        assert!(detail(&either, "7.4.3").unwrap().conditions.is_empty());
    }

    #[test]
    fn same_product_platform_entries_restrict_the_match() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert!(detail(&entry, "7.4.3").unwrap().conditions.is_empty());
        assert!(detail(&entry, "7.4.2").is_none());
    }

    #[test]
    fn negated_nodes_become_conditions() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"negate":true,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert_eq!(
            detail(&entry, "7.4.3").unwrap().conditions,
            vec!["not cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"]
        );
        let excluded = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"negate":true,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert!(detail(&excluded, "7.4.3").is_none());
        assert!(detail(&excluded, "7.4.2").is_some());
    }

    #[test]
    fn exact_versions_also_respect_listed_ranges() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:1.0.0:*:*:*:*:*:*:*","versionStartIncluding":"1.0.1"}]}]}]"#,
        );
        assert!(!matches(&entry, "1.0.0"));
    }

    #[test]
    fn long_condition_lists_are_summarised() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"operator":"AND","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:a:a:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:b:b:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:c:c:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:d:d:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:e:e:*:*:*:*:*:*:*:*"}]}]}]"#,
        );
        let conditions = detail(&entry, "7.4.3").unwrap().conditions;
        assert_eq!(conditions.len(), MAX_CONDITIONS + 1);
        assert_eq!(conditions.last().map(String::as_str), Some("2 more"));
    }

    #[test]
    fn unconditional_configurations_win_over_conditional_ones() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:x:y:-:*:*:*:*:*:*:*"}]}]},{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*"}]}]}]"#,
        );
        let found = detail(&entry, "7.4.3").unwrap();
        assert!(found.conditions.is_empty());
        assert_eq!(found.range, "listed version 7.4.3");
    }

    #[test]
    fn exactly_the_maximum_number_of_conditions_is_not_summarised() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"operator":"AND","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:a:a:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:b:b:*:*:*:*:*:*:*:*"},{"vulnerable":false,"criteria":"cpe:2.3:a:c:c:*:*:*:*:*:*:*:*"}]}]}]"#,
        );
        let conditions = detail(&entry, "7.4.3").unwrap().conditions;
        assert_eq!(conditions.len(), MAX_CONDITIONS);
        assert!(
            !conditions
                .iter()
                .any(|condition| condition.ends_with("more"))
        );
    }

    #[test]
    fn any_version_entries_of_the_detected_product_are_satisfied() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert!(detail(&entry, "7.4.3").unwrap().conditions.is_empty());
        let exact_platform = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:php:php:-:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert!(detail(&exact_platform, "7.4.3").is_none());
    }

    #[test]
    fn entries_for_one_build_of_the_product_become_conditions() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.3:*:windows:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:other:thing:1:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.4:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.4:*:windows:*:*:*:*:*"}]}]}]"#,
        );
        let windows = detail(&entry, "7.4.3").unwrap();
        assert_eq!(windows.conditions, ["the windows build"]);
        assert!(windows.criteria.contains("windows"));
        assert!(detail(&entry, "7.4.5").is_none());
    }

    #[test]
    fn entries_for_every_build_win_over_a_single_build() {
        let entry = cve(
            r#"[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:lts:*:*:*","versionEndExcluding":"8"},{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:-:*:*:*","versionEndExcluding":"9"}]}]}]"#,
        );
        let found = detail(&entry, "7.4.3").unwrap();
        assert!(found.conditions.is_empty());
        assert_eq!(found.criteria, "cpe:2.3:a:php:php:*:*:*:*:-:*:*:*");
        assert_eq!(found.range, "affected range < 9");
    }

    #[test]
    fn a_build_condition_is_joined_with_required_products() {
        let entry = cve(
            r#"[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:x64:*"}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:other:os:-:*:*:*:*:*:*:*"}]}]}]"#,
        );
        assert_eq!(
            detail(&entry, "7.4.3").unwrap().conditions,
            ["the x64 build", "cpe:2.3:o:other:os:-:*:*:*:*:*:*:*"]
        );
    }
}
