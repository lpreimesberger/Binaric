//! `grammars/binaric.gbnf` against the op, effect and resource tables, both ways: a name the
//! language has and the grammar lacks cannot be sampled, and a name the grammar has and the
//! language lacks samples programs that do not parse.

use std::collections::{BTreeMap, BTreeSet};

use binaric::ir::{BedrockId, ChanTypedOp, EffectMask, PeriphOp, PrimOp, ResourceId};
use binaric::sexpr::SUGAR_PRIM_NAMES;
use binaric::skill::inventory_markdown;

type Rules = BTreeMap<String, BTreeSet<String>>;

/// The quoted literals of each rule, trimmed (`"chan_send_t "` is the op `chan_send_t`).
/// Comments and character classes are skipped.
fn literals_by_rule(grammar: &str) -> Rules {
    let mut rules = Rules::new();
    let mut rule = String::new();
    let mut word = String::new();
    let mut chars = grammar.chars();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                chars.find(|&c| c == '\n');
            }
            '[' => {
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            chars.next();
                        }
                        ']' => break,
                        _ => {}
                    }
                }
            }
            '"' => {
                let mut lit = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => lit.extend(chars.next()),
                        '"' => break,
                        c => lit.push(c),
                    }
                }
                rules
                    .entry(rule.clone())
                    .or_default()
                    .insert(lit.trim().to_string());
            }
            ':' if chars.as_str().starts_with(":=") => rule = std::mem::take(&mut word),
            c if c.is_ascii_alphanumeric() || c == '-' => word.push(c),
            c if c.is_whitespace() => {
                // Keep the word before `::=`; any other word ends here.
                if !chars.as_str().trim_start().starts_with("::=") {
                    word.clear();
                }
            }
            _ => word.clear(),
        }
    }
    rules
}

fn grammar() -> Rules {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/grammars/binaric.gbnf");
    literals_by_rule(&std::fs::read_to_string(path).expect("read grammars/binaric.gbnf"))
}

/// Literals of every rule named `prefix` or `prefix-<n>`.
fn group(rules: &Rules, prefix: &str) -> BTreeSet<String> {
    let found: BTreeSet<String> = rules
        .iter()
        .filter(|(name, _)| {
            name.strip_prefix(prefix).is_some_and(|rest| {
                rest.is_empty()
                    || rest
                        .strip_prefix('-')
                        .is_some_and(|n| n.parse::<u8>().is_ok())
            })
        })
        .flat_map(|(_, lits)| lits.iter().cloned())
        .filter(|l| !l.is_empty())
        .collect();
    assert!(!found.is_empty(), "grammar has no `{prefix}` rules");
    found
}

fn diff(what: &str, table: &BTreeSet<String>, grammar: &BTreeSet<String>) -> Option<String> {
    let missing: Vec<_> = table.difference(grammar).collect();
    let stale: Vec<_> = grammar.difference(table).collect();
    (!missing.is_empty() || !stale.is_empty())
        .then(|| format!("{what}: missing from grammar {missing:?}; stale in grammar {stale:?}"))
}

fn assert_in_sync(checks: impl IntoIterator<Item = Option<String>>) {
    let problems: Vec<String> = checks.into_iter().flatten().collect();
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

fn names<'a>(it: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    it.into_iter().map(str::to_string).collect()
}

/// First column of a generated inventory table, without the header rows.
fn inventory_rows(heading: &str, column: usize) -> Vec<String> {
    inventory_markdown(None)
        .lines()
        .skip_while(|l| *l != heading)
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            let cell = l.split('|').nth(column + 1).expect("table column");
            cell.trim().trim_matches('`').to_string()
        })
        .collect()
}

#[test]
fn op_names_match() {
    let g = grammar();
    let mut prims = group(&g, "value-prim");
    prims.extend(group(&g, "stmt-prim"));
    assert_in_sync([
        diff(
            "prims",
            &names(PrimOp::ALL.iter().map(|o| o.name())),
            &prims,
        ),
        diff(
            "sugar prims",
            &names(SUGAR_PRIM_NAMES.iter().copied()),
            &group(&g, "sugar-prim"),
        ),
        diff(
            "bedrocks",
            &names(BedrockId::ALL.iter().map(|o| o.name())),
            &group(&g, "bedrock"),
        ),
        diff(
            "periph ops",
            &names(PeriphOp::ALL.iter().map(|o| o.name())),
            &group(&g, "periph"),
        ),
        diff(
            "typed-channel ops",
            &names(ChanTypedOp::ALL_KINDS.iter().map(|o| o.name())),
            &group(&g, "typed"),
        ),
    ]);
}

/// A pure single-output prim may nest in a value position; any other must be bound first.
#[test]
fn prims_nest_exactly_when_the_parser_allows_it() {
    let g = grammar();
    let nestable = PrimOp::ALL.iter().filter(|op| {
        op.output_types().len() == 1
            && !op
                .input_types()
                .iter()
                .chain(op.output_types())
                .any(|t| t.is_linear())
    });
    assert_in_sync([diff(
        "nestable prims (value-prim*)",
        &names(nestable.map(|o| o.name())),
        &group(&g, "value-prim"),
    )]);
}

#[test]
fn effect_and_resource_names_match() {
    let g = grammar();

    let effects: BTreeSet<String> = inventory_rows("## Effects", 1).into_iter().collect();
    assert_eq!(
        effects.len(),
        EffectMask::ALL_KNOWN_BITS.count_ones() as usize,
        "inventory effect table does not cover src/ir.rs: {effects:?}"
    );

    let units = ResourceId::ALL
        .iter()
        .map(|r| r.name().into_owned())
        .collect();
    let families: BTreeSet<String> = inventory_rows("## Resources", 0)
        .iter()
        .filter_map(|row| row.strip_prefix("(cap ")?.strip_suffix(":<n>)"))
        .map(str::to_string)
        .collect();
    assert!(!families.is_empty(), "no parameterized resources found");

    assert_in_sync([
        diff("effects", &effects, &group(&g, "effect")),
        diff("resources", &units, &group(&g, "resource-unit")),
        diff(
            "resource families",
            &families,
            &group(&g, "resource-family"),
        ),
    ]);
}
