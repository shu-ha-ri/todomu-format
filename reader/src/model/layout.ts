/**
 * The sidebar layout (1-model.md §1.12.4): the bytes of `Layout(bytes)`,
 * postcard of `Stored::V1(Layout)`, and how a reader arranges lists by it.
 *
 * Browser-safe: no Node APIs.
 */

import { Reader, Writer } from '../postcard.ts';

export interface LayoutGroup {
  readonly id: string;
  readonly name: string;
  readonly collapsed: boolean;
  readonly lists: readonly string[];
}

export interface Layout {
  readonly lists: readonly string[];
  readonly groups: readonly LayoutGroup[];
}

/**
 * Reads the layout's bytes, or null if this reader can't (a later
 * variant, or bytes that don't read): then the bytes are kept unchanged
 * and lists show in list order.
 */
export function decodeLayout(bytes: Uint8Array): Layout | null {
  const read = (): Layout => {
    const r = new Reader(bytes);
    if (r.variant() !== 0) throw new Error('not V1');
    const lists = r.seq((r) => r.text());
    const groups = r.seq((r) => ({ id: r.text(), name: r.text(), collapsed: r.bool(), lists: r.seq((r) => r.text()) }));
    r.done();
    return { lists, groups };
  };
  try {
    return read();
  } catch {
    return null;
  }
}

export function encodeLayout(layout: Layout): Uint8Array {
  const w = new Writer().variant(0);
  w.seq(layout.lists, (w, id) => w.text(id));
  w.seq(layout.groups, (w, g) => {
    w.text(g.id).text(g.name).bool(g.collapsed);
    w.seq(g.lists, (w, id) => w.text(id));
  });
  return w.finish();
}

/** The sidebar as shown: ungrouped lists, then groups, by the layout. */
export interface Arranged {
  readonly ungrouped: readonly string[];
  readonly groups: readonly (LayoutGroup & { readonly lists: readonly string[] })[];
}

/**
 * Arranges `lists` (my lists' ids as text, in list order, the Inbox left
 * out) by a layout: an id I don't have is skipped, a list named twice
 * counts where first named, and lists it doesn't name follow ungrouped
 * in list order. With no layout (or one that doesn't read), list order.
 */
export function arrange(lists: readonly string[], layout: Layout | null): Arranged {
  const have = new Set(lists);
  const placed = new Set<string>();
  const take = (ids: readonly string[]): string[] =>
    ids.filter((id) => have.has(id) && !placed.has(id) && (placed.add(id), true));
  if (layout === null) return { ungrouped: [...lists], groups: [] };
  const ungrouped = take(layout.lists);
  const groups = layout.groups.map((g) => ({ ...g, lists: take(g.lists) }));
  // 1-model.md §1.12.4: after the ungrouped lists the layout names, in list order.
  for (const id of lists) if (!placed.has(id)) ungrouped.push(id);
  return { ungrouped, groups };
}

/**
 * My lists shown as one sequence (1-model.md §1.12.4), the Inbox left out
 * (it goes first): the ungrouped lists, then each group's lists in group
 * order, as the layout arranges the lists that aren't archived; then, for
 * a reader that offers them, the archived ones in list order. `lists` are
 * in list order (sort key, then id).
 */
export function inSequence(
  lists: readonly { readonly id: string; readonly archived: boolean }[],
  layout: Layout | null,
): { readonly shown: readonly string[]; readonly archived: readonly string[] } {
  const a = arrange(
    lists.filter((l) => !l.archived).map((l) => l.id),
    layout,
  );
  return {
    shown: [...a.ungrouped, ...a.groups.flatMap((g) => g.lists)],
    archived: lists.filter((l) => l.archived).map((l) => l.id),
  };
}
