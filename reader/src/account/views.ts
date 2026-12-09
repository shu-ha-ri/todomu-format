/**
 * The views an account shows (1-model.md §1.13, §1.14), as plain data:
 * lists, each list's open tasks in order with their sub-tasks, and its
 * done tasks; dates as their text forms (§1.1).
 *
 * Browser-safe: no Node APIs.
 */

import { toHex } from '../bytes.ts';
import { rawOf } from '../cbor.ts';
import { parseDateTime } from '../merge/calendar.ts';
import type { ListViewEntry, TaskView } from '../merge/replica.ts';
import type { Ends, Recurrence, Rule, When } from '../model/types.ts';
import { uuidText } from '../model/text.ts';

/**
 * A `When` in its text form (1-model.md §1.1): `2026-12-05`,
 * `2026-12-05T09:00` (`:SS` only if not 0), `2026-12-05T09:00[Europe/Berlin]`.
 */
export function whenText(w: When | null): string | null {
  if (w === null) return null;
  if (w.type === 'Date') return w.date;
  const dt = parseDateTime(w.at);
  // Seconds and a fraction are shown when the time has either.
  const at = dt !== null && dt.leap !== true && dt.nanos % 60_000_000_000n === 0n ? w.at.slice(0, -3) : w.at;
  return w.type === 'Floating' ? at : `${at}[${w.tz}]`;
}

export interface RecurrenceOut {
  readonly rule: Rule;
  readonly start: string;
  readonly ends: Ends | null;
  readonly fromCompletion: boolean;
}

export function recurrenceOut(r: Recurrence | null): RecurrenceOut | null {
  return r === null ? null : { rule: r.rule, start: r.start, ends: r.ends, fromCompletion: r.anchor === 'FromCompletion' };
}

export type Status = 'Open' | 'Done' | 'LetGo';

export interface SubtaskOut {
  readonly id: string;
  readonly title: string;
  readonly notes: string | null;
  readonly status: Status;
  readonly done: boolean;
  readonly flagged: boolean;
  readonly tags: readonly string[];
  readonly plannedFor: string | null;
  readonly deadline: string | null;
  readonly recurrence: RecurrenceOut | null;
}

export interface TaskOut extends SubtaskOut {
  readonly subtasks: readonly SubtaskOut[];
}

export interface ListOut {
  readonly id: string;
  /** As shown: "Quick List" for my Inbox (§1.13). */
  readonly name: string;
  readonly archived: boolean;
  readonly inbox: boolean;
  readonly role: 'Owner' | 'Editor' | 'Viewer' | null;
}

export interface ListContents {
  readonly list: ListOut;
  readonly tasks: readonly TaskOut[];
  readonly done: readonly TaskOut[];
  /** Per task id, its live extension fields: name → the value's CBOR, hex. */
  readonly extensions: Readonly<Record<string, Readonly<Record<string, string>>>>;
}

function subtaskOut(t: TaskView): SubtaskOut {
  return {
    id: uuidText(t.id),
    title: t.title,
    notes: t.notes,
    status: t.state.type,
    done: t.state.type !== 'Open',
    flagged: t.flagged,
    tags: t.tags,
    plannedFor: whenText(t.plannedFor),
    deadline: whenText(t.deadline),
    recurrence: recurrenceOut(t.recurrence),
  };
}

export function taskOut(e: ListViewEntry): TaskOut {
  return { ...subtaskOut(e.task), subtasks: e.subtasks.map(subtaskOut) };
}

/** The live extension fields of the given tasks, by task id text, the values' CBOR as hex. */
export function extensionsOut(tasks: Iterable<TaskView>): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = {};
  for (const t of tasks) {
    if (t.extensions.length === 0) continue;
    const m: Record<string, string> = {};
    for (const [name, item] of t.extensions) m[name] = toHex(rawOf(item));
    out[uuidText(t.id)] = m;
  }
  return out;
}
