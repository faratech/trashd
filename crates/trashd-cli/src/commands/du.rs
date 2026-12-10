use crate::util::*;
use colored::Colorize;
use trashd_common::TrashStore;

pub fn run(store: &TrashStore, top: usize) {
    let entries = match store.list_for_query(|_| true) {
        Ok(e) => e,
        Err(e) => fatal_untrusted(e),
    };

    if entries.is_empty() {
        println!("{}", "Trash is empty.".dimmed());
        return;
    }

    let total_count = entries.len();
    let total = saturating_total_size(entries.iter().filter_map(|e| e.info.size));
    let entries = largest_first(entries, top, |entry| entry.info.size.unwrap_or(0));

    with_buffered_stdout(|out| {
        writeln!(
            out,
            "{:>10} {:<30} {}",
            "SIZE".bold(),
            "ORIGINAL PATH".bold(),
            "ID".bold(),
        )?;

        for entry in entries.iter().take(top) {
            let size = entry
                .info
                .size
                .map(format_size)
                .unwrap_or_else(|| "?".into());
            let path = printable_path(&entry.info.original_path);
            let path_display = truncate_path(&path, 50);
            writeln!(
                out,
                "{:>10} {:<30} {}",
                size,
                path_display,
                printable(&entry.id).dimmed()
            )?;
        }

        if total_count > entries.len() {
            writeln!(out, "  ... and {} more items", total_count - entries.len())?;
        }
        writeln!(out, "\n{}: {}", "Total".bold(), format_size(total))
    });
}

/// The `top` largest of `items` (all of them for 0), largest first, and
/// among equals in the order they were listed, which is newest first.
/// Only the shown rows are sorted: the rest is partitioned off in O(N).
/// The partition alone left equal sizes in an arbitrary order, so a trash
/// of same-sized entries showed whichever five it happened to keep.
fn largest_first<T>(items: Vec<T>, top: usize, size: impl Fn(&T) -> u64) -> Vec<T> {
    let mut ranked: Vec<(usize, T)> = items.into_iter().enumerate().collect();
    let rank = |(listed, item): &(usize, T)| (std::cmp::Reverse(size(item)), *listed);
    if top > 0 && ranked.len() > top {
        ranked.select_nth_unstable_by_key(top - 1, rank);
        ranked.truncate(top);
    }
    ranked.sort_by_key(rank);
    ranked.into_iter().map(|(_, item)| item).collect()
}

#[cfg(test)]
mod tests {
    use super::largest_first;

    #[test]
    fn equal_sizes_keep_their_listing_order() {
        // (size, name), listed newest first.
        let listed: Vec<(u64, u32)> = (0..6000).map(|i| (64, i)).collect();
        let shown = largest_first(listed.clone(), 5, |item| item.0);
        assert_eq!(shown, &listed[..5]);
        let mut mixed = listed;
        mixed[4000].0 = 900;
        mixed[17].0 = 900;
        mixed[5999].0 = 70;
        let shown = largest_first(mixed.clone(), 4, |item| item.0);
        assert_eq!(shown, [(900, 17), (900, 4000), (70, 5999), (64, 0)]);
        // Everything, when no limit is asked for.
        assert_eq!(largest_first(mixed, 0, |item| item.0).len(), 6000);
    }
}
