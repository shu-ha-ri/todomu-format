/**
 * Parents, sub-tasks and loops: the reading rule (2-merge.md §2.5.2).
 * Worked out when reading, never written.
 *
 * Browser-safe: no Node APIs.
 */

import { compare, toHex } from '../bytes.ts';
import type { Bytes, Hlc } from '../model/types.ts';
import { compareHlc } from './hlc.ts';
import { compareKeys } from './sortkey.ts';

/** What the reading rule needs of each created task of one list. */
export interface TreeTask {
  readonly id: Bytes;
  readonly deleted: boolean;
  /** The link: the target id (or null for none), its age, and whether it is born. */
  readonly link: { readonly target: Bytes | null; readonly age: Hlc; readonly born: boolean };
  readonly deletedWith: readonly Bytes[];
  readonly sortKey: string;
}

/** Where a task stands. `by` is the deleted task it is gone by (null: an unknown parent). */
export type Standing =
  | { readonly type: 'gone'; readonly by: string | null }
  | { readonly type: 'top' }
  | { readonly type: 'under'; readonly parent: string; readonly via: string | null };

export interface Tree {
  /** By task id (hex), for every created task. */
  readonly standing: ReadonlyMap<string, Standing>;
  /** Tasks whose link rule 2 ignores (loops), by id hex. */
  readonly ignored: ReadonlySet<string>;
  /** Per top-level task (hex), the tasks shown under it in rule 5 order. */
  readonly children: ReadonlyMap<string, readonly string[]>;
}

function byAgeThenId(a: TreeTask, b: TreeTask): number {
  return compareHlc(a.link.age, b.link.age) || compare(a.id, b.id);
}

/** Applies the reading rule to every created task of one list. */
export function readTree(tasks: readonly TreeTask[]): Tree {
  const byId = new Map(tasks.map((t) => [toHex(t.id), t] as const));
  const target = new Map<string, string | null>();
  for (const [k, t] of byId) {
    const to = t.link.target === null ? null : toHex(t.link.target);
    target.set(k, to === k ? null : to); // rule 1: a self-link is no link
  }

  // Rule 2: in each loop, ignore the link of the task with the smallest (age, id).
  const ignored = new Set<string>();
  const state = new Map<string, 'visiting' | 'done'>();
  for (const start of byId.keys()) {
    if (state.has(start)) continue;
    const path: string[] = [];
    let cur: string | null = start;
    while (cur !== null && byId.has(cur) && !state.has(cur)) {
      state.set(cur, 'visiting');
      path.push(cur);
      cur = target.get(cur) ?? null;
    }
    if (cur !== null && state.get(cur) === 'visiting') {
      const loop = path.slice(path.indexOf(cur)).map((k) => byId.get(k)!);
      loop.sort(byAgeThenId);
      ignored.add(toHex(loop[0]!.id));
    }
    for (const k of path) state.set(k, 'done');
  }
  for (const k of ignored) target.set(k, null);

  // Rule 3 and 4, top down.
  const standing = new Map<string, Standing>();
  const resolve = (k: string): Standing => {
    const known = standing.get(k);
    if (known !== undefined) return known;
    const t = byId.get(k)!;
    let s: Standing;
    const to = target.get(k) ?? null;
    if (t.deleted) s = { type: 'gone', by: k };
    else if (to === null) s = { type: 'top' };
    else if (!byId.has(to)) s = t.link.born ? { type: 'gone', by: null } : { type: 'top' };
    else {
      const p = resolve(to);
      if (p.type === 'gone') {
        const named = p.by !== null && byId.get(p.by)!.deletedWith.some((d) => toHex(d) === k);
        s = t.link.born || named ? { type: 'gone', by: p.by } : { type: 'top' };
      } else if (p.type === 'top') s = { type: 'under', parent: to, via: null };
      else s = { type: 'under', parent: p.parent, via: to };
    }
    standing.set(k, s);
    return s;
  };
  for (const k of byId.keys()) resolve(k);

  // Rule 5: order under each parent.
  const under = new Map<string, string[]>();
  for (const [k, s] of standing) {
    if (s.type === 'under') under.set(s.parent, [...(under.get(s.parent) ?? []), k]);
  }
  const children = new Map<string, string[]>();
  const order = (a: string, b: string): number => {
    const ta = byId.get(a)!;
    const tb = byId.get(b)!;
    return compareKeys(ta.sortKey, tb.sortKey) || compare(ta.id, tb.id);
  };
  for (const [parent, ks] of under) {
    ks.sort(order);
    const out: string[] = [];
    const emit = (via: string | null): void => {
      for (const k of ks) {
        const s = standing.get(k) as { via: string | null };
        if (s.via === via) {
          out.push(k);
          emit(k);
        }
      }
    };
    emit(null);
    children.set(parent, out);
  }
  return { standing, ignored, children };
}
