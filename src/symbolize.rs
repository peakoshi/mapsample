//! Naming folded frames from an MSVC linker map (`link.exe /MAP`).
//!
//! A frame `app.exe+0x1a2b` is the RVA `0x1a2b` in `app.exe`; the map of the same build lists
//! every public and static symbol with its address. The nearest symbol at or below the RVA,
//! inside a code section, names the frame. No PDB, no debug help library and no network are
//! involved, so this works on any host.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use crate::Error;

/// Rows in each list of the flat report by default.
pub const DEFAULT_TOP: usize = 60;

/// The code symbols of one linker map, by RVA.
#[derive(Clone, Debug, Default)]
pub struct SymbolMap {
    /// Sorted by RVA; one entry per address (the first name in the map wins).
    symbols: Vec<(u64, String)>,
    /// Code ranges `[start, end)` by RVA, sorted and disjoint. Empty when the map has no
    /// section table: then any RVA at or above a symbol resolves.
    code: Vec<(u64, u64)>,
}

impl SymbolMap {
    /// The symbol at or below `rva` in the same code range, and the distance to it.
    #[must_use]
    pub fn lookup(&self, rva: u64) -> Option<(&str, u64)> {
        let floor = if self.code.is_empty() {
            0
        } else {
            containing_range(&self.code, rva)?.0
        };
        let after = self.symbols.partition_point(|(start, _)| *start <= rva);
        let (start, name) = self.symbols.get(after.checked_sub(1)?)?;
        (*start >= floor).then(|| (name.as_str(), rva - start))
    }

    /// Code symbols held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Whether no symbol is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// The code ranges `[start, end)` by RVA, from the map's section table.
    #[must_use]
    pub fn code_ranges(&self) -> &[(u64, u64)] {
        &self.code
    }
}

fn is_hex(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `ssss:oooooooo`: a section number and an offset in it.
fn section_offset(token: &str) -> Option<(u16, u64)> {
    let (section, offset) = token.split_once(':')?;
    if !is_hex(section, 4) || !is_hex(offset, 8) {
        return None;
    }
    Some((
        u16::from_str_radix(section, 16).ok()?,
        u64::from_str_radix(offset, 16).ok()?,
    ))
}

fn containing_range(ranges: &[(u64, u64)], address: u64) -> Option<(u64, u64)> {
    let after = ranges.partition_point(|&(start, _)| start <= address);
    let &(start, end) = ranges.get(after.checked_sub(1)?)?;
    (address < end).then_some((start, end))
}

fn merge_ranges(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    let mut len = 0;
    for at in 0..ranges.len() {
        let (start, end) = ranges[at];
        if len > 0 && start <= ranges[len - 1].1 {
            ranges[len - 1].1 = ranges[len - 1].1.max(end);
        } else {
            ranges[len] = (start, end);
            len += 1;
        }
    }
    ranges.truncate(len);
}

/// Parse an MSVC link map.
///
/// The map gives the preferred load address, the section table, and symbol addresses.
/// Symbols inside a `CODE` group are kept by RVA (`Rva+Base` minus the preferred address).
/// Without a section table, symbols of section 1 are kept. Malformed rows are skipped.
/// Conflicting load addresses or conflicting bases within a code section are errors.
pub fn parse_map(text: &str) -> Result<SymbolMap, Error> {
    let mut preferred = None;
    // Section number to its CODE ranges in section-relative offsets.
    let mut code_groups: HashMap<u16, Vec<(u64, u64)>> = HashMap::new();
    let mut table_seen = false;
    let mut raw = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Preferred load address is ") {
            if let Ok(address) = u64::from_str_radix(rest.trim(), 16) {
                if preferred.is_some_and(|previous| previous != address) {
                    return Err(Error::InvalidMap(
                        "conflicting preferred load addresses".to_owned(),
                    ));
                }
                preferred = Some(address);
            }
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let (Some((section, offset)), Some(name), Some(address_or_group)) = (
            tokens.next().and_then(section_offset),
            tokens.next(),
            tokens.next(),
        ) else {
            continue;
        };
        if section == 0 {
            continue;
        }
        // A section row has a length, a name, and a class.
        if let Some(length) = name
            .strip_suffix(['H', 'h'])
            .filter(|length| is_hex(length, 8))
            .and_then(|length| u64::from_str_radix(length, 16).ok())
        {
            let Some(class) = tokens.next() else { continue };
            table_seen = true;
            if class == "CODE" && length > 0 {
                code_groups
                    .entry(section)
                    .or_default()
                    .push((offset, offset + length));
            }
        } else if is_hex(address_or_group, 16)
            && !name.chars().any(char::is_control)
            && let Ok(address) = u64::from_str_radix(address_or_group, 16)
        {
            raw.push((section, offset, address, name));
        }
    }
    let preferred = preferred
        .ok_or_else(|| Error::InvalidMap("no \"Preferred load address\" line".to_owned()))?;
    for groups in code_groups.values_mut() {
        merge_ranges(groups);
    }
    let mut symbols = Vec::new();
    let mut section_rva = HashMap::new();
    for (section, offset, address, name) in raw {
        let Some(rva) = address.checked_sub(preferred) else {
            continue;
        };
        let Some(base) = rva.checked_sub(offset) else {
            continue;
        };
        if table_seen {
            let Some((_, end)) = code_groups
                .get(&section)
                .and_then(|groups| containing_range(groups, offset))
            else {
                continue;
            };
            if base.checked_add(end).is_none() {
                continue;
            }
        } else if section != 1 {
            continue;
        }
        if *section_rva.entry(section).or_insert(base) != base {
            return Err(Error::InvalidMap(format!(
                "conflicting bases for section {section:04x}"
            )));
        }
        symbols.push((rva, name.to_owned()));
    }
    if symbols.is_empty() {
        return Err(Error::InvalidMap(
            "no code symbols (is it an MSVC /MAP file?)".to_owned(),
        ));
    }
    // Stable: of several names at one address, the first in the map wins.
    symbols.sort_by_key(|(rva, _)| *rva);
    symbols.dedup_by_key(|(rva, _)| *rva);
    let mut code = Vec::new();
    for (section, groups) in &code_groups {
        let Some(&base) = section_rva.get(section) else {
            continue;
        };
        for &(start, end) in groups {
            if let Some(end) = base.checked_add(end) {
                code.push((base + start, end));
            }
        }
    }
    merge_ranges(&mut code);
    Ok(SymbolMap { symbols, code })
}

/// The readable form of a linker symbol: Rust names (legacy and v0) demangled without the
/// hash; anything else (C, MSVC-decorated C++) as it is.
#[must_use]
pub fn demangle(raw: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(raw))
}

fn module_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or_default()
}

/// The offset text of a folded frame whose module matches.
fn module_offset<'a>(frame: &'a str, module: &str) -> Option<&'a str> {
    let (path, offset) = frame.rsplit_once('+')?;
    let name = module_basename(path);
    if name.is_empty()
        || !(name.eq_ignore_ascii_case(module)
            || (!(name.is_ascii() && module.is_ascii())
                && name
                    .chars()
                    .flat_map(char::to_lowercase)
                    .eq(module.chars().flat_map(char::to_lowercase))))
    {
        return None;
    }
    offset
        .strip_prefix("0x")
        .or_else(|| offset.strip_prefix("0X"))
}

/// One folded line: the stack and its count.
fn split_line(line: &str) -> Option<(&str, u64)> {
    let (stack, count) = line.trim_end().rsplit_once(char::is_whitespace)?;
    let stack = stack.trim_end();
    if stack.split(';').any(|frame| frame.trim().is_empty()) {
        return None;
    }
    Some((stack, count.parse().ok()?))
}

/// The result of [`symbolize`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Symbolized {
    /// The folded text with named frames; stacks that became equal are merged.
    pub folded: String,
    /// Per thread label, the top self and inclusive functions.
    pub flat: String,
    /// Frame samples named.
    pub named: u64,
    /// Frame samples seen in the module.
    pub in_module: u64,
    /// Lines that were not `stack count`.
    pub skipped_lines: u64,
}

/// Name the frames of `module` in folded text `folded` from `map`; frames of other modules
/// stay as they are. `top` rows are kept in each list of the flat report.
///
/// The module basename uses the same substitutions as folded output. Names such as
/// `a;b.exe` and `a,b.exe` are indistinguishable in that format.
#[must_use]
pub fn symbolize(folded: &str, map: &SymbolMap, module: &str, top: usize) -> Symbolized {
    // Per thread label: samples, self counts, inclusive counts.
    #[derive(Default)]
    struct Thread {
        samples: u64,
        own: HashMap<String, u64>,
        inclusive: HashMap<String, u64>,
    }
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    let mut threads: BTreeMap<String, Thread> = BTreeMap::new();
    let mut result = Symbolized::default();
    let module: String = module_basename(module)
        .chars()
        .map(crate::profile::folded_char)
        .collect();
    for line in folded.lines().filter(|line| !line.trim().is_empty()) {
        let Some((stack, count)) = split_line(line) else {
            result.skipped_lines += 1;
            continue;
        };
        let mut frames = stack.split(';');
        let Some(thread) = frames.next() else {
            continue;
        };
        let mut names = Vec::new();
        for frame in frames {
            let offset = module_offset(frame, &module);
            if offset.is_some() {
                result.in_module = result.in_module.saturating_add(count);
            }
            if let Some((name, _)) = offset
                .and_then(|offset| u64::from_str_radix(offset, 16).ok())
                .and_then(|rva| map.lookup(rva))
            {
                result.named = result.named.saturating_add(count);
                names.push(demangle(name).replace(';', ","));
            } else {
                names.push(frame.to_owned());
            }
        }
        let mut key = thread.to_owned();
        for name in &names {
            key.push(';');
            key.push_str(name);
        }
        let slot = merged.entry(key).or_default();
        *slot = slot.saturating_add(count);

        let entry = threads.entry(thread.to_owned()).or_default();
        entry.samples = entry.samples.saturating_add(count);
        if let Some(leaf) = names.last() {
            let own = entry.own.entry(leaf.clone()).or_default();
            *own = own.saturating_add(count);
        }
        let mut included = HashSet::new();
        for name in &names {
            if included.insert(name) {
                let inclusive = entry.inclusive.entry(name.clone()).or_default();
                *inclusive = inclusive.saturating_add(count);
            }
        }
    }
    for (stack, count) in &merged {
        let _ = writeln!(result.folded, "{stack} {count}");
    }
    for (thread, data) in &threads {
        let _ = writeln!(
            result.flat,
            "=== thread {thread:?}: {} samples",
            data.samples
        );
        for (title, counts) in [
            ("self (leaf function)", &data.own),
            ("inclusive (function on the stack)", &data.inclusive),
        ] {
            let _ = writeln!(result.flat, "-- {title}");
            let mut rows: Vec<(&String, &u64)> = counts.iter().collect();
            rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (name, count) in rows.into_iter().take(top) {
                let percent = *count as f64 * 100.0 / data.samples.max(1) as f64;
                let _ = writeln!(result.flat, "{count:8} {percent:5.1}%  {name}");
            }
        }
        result.flat.push('\n');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = " app

 Timestamp is 6af3f42e (Tue Nov 10 23:50:54 2026)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 00003800H .text$mn                CODE
 0001:00003800 00000100H .text$x                 CODE
 0002:00000000 00001000H .rdata                  DATA

  Address         Publics by Value              Rva+Base               Lib:Object

 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>
 0001:00000000       _ZN3app6render4draw17h0123456789abcdefE 0000000140001000 f   app.lib:render.o
 0001:00001000       _RNvCs15kBYyAo9fc_7mycrate7example 0000000140002000 f   mycrate.lib:x.o
 0001:00002000       memcpy                     0000000140003000 f   vcruntime.lib:memcpy.o
 0001:00002000       memmove_alias              0000000140003000 f   vcruntime.lib:memcpy.o
 0001:00002800       ?process@Worker@@QEAAXXZ   0000000140003800 f   worker.obj
 0001:000zzzzz       broken                     0000000140003900 f   x.obj
 0001:00002900       no_address_here            f   x.obj
 0002:00000010       ??_C@_05data               0000000140004010     app.obj
 0001:00002a00       before_base                0000000040000000 f   x.obj

 entry point at        0001:00000000

 Static symbols

 0001:00003800       app_static_helper          0000000140004800 f   app.obj
";

    #[test]
    fn map_parses_code_symbols_relative_to_the_preferred_base() {
        let map = parse_map(MAP).unwrap();
        // memmove_alias shares memcpy's address; the data symbol, the absolute one, the
        // broken lines and the address below the base are skipped.
        assert_eq!(map.len(), 5, "{map:?}");
        assert_eq!(
            map.lookup(0x1000),
            Some(("_ZN3app6render4draw17h0123456789abcdefE", 0))
        );
        assert_eq!(map.lookup(0x1fff).map(|s| s.1), Some(0xfff));
        assert_eq!(map.lookup(0x3010), Some(("memcpy", 0x10)));
        assert_eq!(
            map.lookup(0x3800).map(|s| s.0),
            Some("?process@Worker@@QEAAXXZ")
        );
        assert_eq!(map.lookup(0x4800).map(|s| s.0), Some("app_static_helper"));
        assert!(map.lookup(0x500).is_none(), "below the first symbol");
    }

    #[test]
    fn code_ranges_come_from_the_section_table() {
        let map = parse_map(MAP).unwrap();
        // Section 1 sits at RVA 0x1000 (its first symbol is at offset 0); its two CODE groups
        // touch and merge.
        assert_eq!(map.code_ranges(), &[(0x1000, 0x4900)]);
        assert!(map.lookup(0x48ff).is_some());
        // Past the code: data, not the last function.
        assert!(map.lookup(0x4900).is_none());
        assert!(map.lookup(0x9_0000).is_none());
        assert!(map.lookup(0xfff).is_none());
    }

    #[test]
    fn without_a_section_table_section_one_is_code() {
        let map = parse_map(
            " Preferred load address is 0000000140000000\n\
             0001:00000010 f1 0000000140001010 f a.obj\n\
             0002:00000000 d1 0000000140005000   a.obj\n",
        )
        .unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map.code_ranges(), []);
        assert_eq!(map.lookup(0x9999), Some(("f1", 0x9999 - 0x1010)));
    }

    #[test]
    fn truncated_section_rows_do_not_disable_the_section_one_fallback() {
        let map = parse_map(
            " Preferred load address is 0000000140000000\n\
             0001:00000000 00001000H .text\n\
             0001:00000000 first 0000000140001000 f app.obj\n",
        )
        .unwrap();
        assert_eq!(map.lookup(0x1006), Some(("first", 6)));
    }

    #[test]
    fn symbols_outside_their_code_groups_do_not_move_or_name_code() {
        let map = parse_map(
            " Preferred load address is 0000000140000000\n\
             0001:00000000 00000010H .text CODE\n\
             0001:00000010 00000010H .data DATA\n\
             0001:00000020 00000010H .text$x CODE\n\
             0001:0000001f bogus_base 000000014000901f f app.obj\n\
             0001:00000000 first 0000000140001000 f app.obj\n\
             0001:00000021 underflow 0000000140000001 f app.obj\n\
             0001:00000020 second 0000000140001020 f app.obj\n\
             0001:00000022 ghost 0000000140001022 f app.obj\n",
        )
        .unwrap();
        assert_eq!(map.code_ranges(), &[(0x1000, 0x1010), (0x1020, 0x1030)]);
        assert_eq!(map.lookup(0x1001), Some(("first", 1)));
        assert_eq!(map.lookup(0x101f), None);
        assert_eq!(map.lookup(0x1030), None);
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn overflowing_code_ranges_never_enable_unbounded_lookup() {
        let text = " Preferred load address is 0000000000000000\n\
                    0001:00000000 00000010H .text CODE\n\
                    0001:00000000 first fffffffffffffff8 f app.obj\n";
        assert!(matches!(parse_map(text), Err(Error::InvalidMap(_))));
    }

    #[test]
    fn conflicting_bases_are_refused() {
        let text = " Preferred load address is 0000000140000000\n\
                    0001:00000000 00000100H .text CODE\n\
                    0001:00000000 first 0000000140001000 f app.obj\n\
                    0001:00000010 second 0000000140002010 f app.obj\n";
        assert!(matches!(parse_map(text), Err(Error::InvalidMap(_))));
        let text = format!("{text} Preferred load address is 0000000140000001\n");
        assert!(matches!(parse_map(&text), Err(Error::InvalidMap(reason))
            if reason.contains("load addresses")));
    }

    #[test]
    fn windows_module_paths_and_case_match_on_any_host() {
        let map = parse_map(MAP).unwrap();
        let result = symbolize(
            "t;D:\\BIN\\\u{00c9}ditor.DLL+0X1010 2\nt;\u{00e9}ditor.dll+0x1010 3\n",
            &map,
            "C:/build/\u{00e9}ditor.dll",
            5,
        );
        assert_eq!(result.folded, "t;app::render::draw 5\n");
    }

    #[test]
    fn maps_without_base_or_symbols_are_refused() {
        assert!(matches!(parse_map("no map"), Err(Error::InvalidMap(_))));
        assert!(matches!(parse_map(""), Err(Error::InvalidMap(_))));
        let no_symbols =
            " Preferred load address is 0000000140000000\n 0001:00000000 00001000H .text CODE\n";
        assert!(matches!(parse_map(no_symbols), Err(Error::InvalidMap(_))));
        let bad_base =
            " Preferred load address is xyz\n 0001:00000000 f 0000000140000000 f a.obj\n";
        assert!(parse_map(bad_base).is_err());
    }

    #[test]
    fn crlf_maps_parse() {
        let map = parse_map(&MAP.replace('\n', "\r\n")).unwrap();
        assert_eq!(map.len(), 5);
    }

    #[test]
    fn rust_names_are_demangled_without_hash() {
        assert_eq!(
            demangle("_ZN3app6render4draw17h0123456789abcdefE"),
            "app::render::draw"
        );
        assert_eq!(
            demangle("_RNvCs15kBYyAo9fc_7mycrate7example"),
            "mycrate::example"
        );
        assert_eq!(demangle("memcpy"), "memcpy");
        assert_eq!(
            demangle("?process@Worker@@QEAAXXZ"),
            "?process@Worker@@QEAAXXZ"
        );
        assert_eq!(demangle(""), "");
    }

    #[test]
    fn symbolizer_matches_the_folded_basename() {
        let map = parse_map(MAP).unwrap();
        let folded = "worker;a,b.exe+0x1000;other.exe+0x1000 2\n";
        for module in [r"C:\with;separator\A;B.exe", "a,b.exe"] {
            let result = symbolize(folded, &map, module, 10);
            assert_eq!((result.named, result.in_module), (2, 2));
            assert_eq!(
                result.folded,
                "worker;app::render::draw;other.exe+0x1000 2\n"
            );
        }
        let unrelated = symbolize(folded, &map, "ab.exe", 10);
        assert_eq!((unrelated.named, unrelated.in_module), (0, 0));
        assert_eq!(unrelated.folded, folded);
    }

    #[test]
    fn frames_are_named_merged_and_profiled() {
        let map = parse_map(MAP).unwrap();
        let folded = "worker;app.exe+0x1000;app.exe+0x2004 3\n\
                      worker;app.exe+0x1008;app.exe+0x2010 2\n\
                      worker;APP.EXE+0x1000;ntdll.dll+0x100 1\n\
                      worker#wait;app.exe+0x3004 4\n\
                      worker;(no-stack) 1\n\
                      worker;jit+0x10 1\n\
                      worker;app.exe+0x9000 1\n";
        let result = symbolize(folded, &map, "app.exe", 10);
        // 0x1000 and 0x1008 are one function; 0x2004 and 0x2010 are one.
        assert!(
            result
                .folded
                .contains("worker;app::render::draw;mycrate::example 5\n"),
            "{}",
            result.folded
        );
        assert!(
            result
                .folded
                .contains("worker;app::render::draw;ntdll.dll+0x100 1\n")
        );
        assert!(result.folded.contains("worker#wait;memcpy 4\n"));
        assert!(result.folded.contains("worker;(no-stack) 1\n"));
        assert!(result.folded.contains("worker;jit+0x10 1\n"));
        // Outside the code ranges: left as it is.
        assert!(result.folded.contains("worker;app.exe+0x9000 1\n"));
        assert_eq!(result.in_module, 3 * 2 + 2 * 2 + 1 + 4 + 1);
        assert_eq!(result.named, 3 * 2 + 2 * 2 + 1 + 4);
        assert_eq!(result.skipped_lines, 0);
        assert!(
            result.flat.contains("=== thread \"worker\": 9 samples"),
            "{}",
            result.flat
        );
        // Self: mycrate::example 5 of 9; inclusive: draw on 6 of 9.
        assert!(
            result.flat.contains("       5  55.6%  mycrate::example"),
            "{}",
            result.flat
        );
        assert!(
            result.flat.contains("       6  66.7%  app::render::draw"),
            "{}",
            result.flat
        );
        assert!(
            result
                .flat
                .contains("=== thread \"worker#wait\": 4 samples")
        );
    }

    #[test]
    fn malformed_folded_lines_are_counted_and_skipped() {
        let map = parse_map(MAP).unwrap();
        let result = symbolize(
            "no count here\nworker;app.exe+0x1000 x\n\n  \nworker;app.exe+0x1000 2\n",
            &map,
            "app.exe",
            5,
        );
        assert_eq!(result.skipped_lines, 2);
        assert_eq!(result.folded, "worker;app::render::draw 2\n");
        let empty = symbolize("", &map, "app.exe", 5);
        assert_eq!(empty, Symbolized::default());
    }

    #[test]
    fn semicolons_in_names_do_not_split_frames() {
        let map = parse_map(
            " Preferred load address is 0000000140000000\n 0001:00000000 a;b 0000000140001000 f x.obj\n",
        )
        .unwrap();
        let result = symbolize("t;app.exe+0x1000 1\n", &map, "app.exe", 5);
        assert_eq!(result.folded, "t;a,b 1\n");
    }

    #[test]
    fn huge_counts_saturate() {
        let map = parse_map(MAP).unwrap();
        let max = u64::MAX;
        let folded = format!(
            "t;app.exe+0x1000;app.exe+0x2000 {max}\nt;app.exe+0x1000;app.exe+0x2000 {max}\n\
             t;app.exe+0x1000 {max}\n"
        );
        let result = symbolize(&folded, &map, "app.exe", 5);
        assert_eq!(result.named, max);
        assert_eq!(result.in_module, max);
        assert!(
            result.flat.contains(&format!("{max} samples")),
            "{}",
            result.flat
        );
        assert!(
            result
                .flat
                .contains(&format!("{max} 100.0%  app::render::draw")),
            "{}",
            result.flat
        );
        assert!(
            result.folded.contains(&format!(" {max}\n")),
            "{}",
            result.folded
        );
    }

    #[test]
    fn top_limits_the_flat_rows() {
        let map = parse_map(MAP).unwrap();
        let folded = "t;app.exe+0x1000 3\nt;app.exe+0x2000 2\nt;app.exe+0x3000 1\n";
        let flat = symbolize(folded, &map, "app.exe", 1).flat;
        assert_eq!(flat.matches('%').count(), 2, "{flat}");
        let none = symbolize(folded, &map, "app.exe", 0).flat;
        assert_eq!(none.matches('%').count(), 0, "{none}");
    }
}
