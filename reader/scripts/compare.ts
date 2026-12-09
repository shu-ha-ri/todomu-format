/**
 * Compares what this reader shows with what the reference shows, for
 * scripts/e2e.sh.
 *
 *   node scripts/compare.ts view <reference.json> <reader.json>
 *   node scripts/compare.ts writes <reference.json> --added <list>=<title> --done <task id> --next <task id>=<date>
 *
 * `reference.json` is `todomu-fixture make`'s expected.json or its `view`
 * output; `reader.json` is `todomu dump`. `view` checks, list by list and
 * in order: the lists (id, name as shown, archived, Inbox, my role, how
 * many open tasks), the open tasks in order and the done ones (id, title,
 * notes, dates as text, flag, tags, state, recurrence, sub-tasks with
 * their state), and the extension fields' bytes. `writes` checks that the
 * reference sees what the reader wrote. Prints each mismatch; exits 1 on any.
 *
 * Fields the reference shows that aren't compared, and why:
 * - `icon`, `color`: how a list looks in the sidebar; the reader shows no
 *   icons.
 * - `canEdit`, `shared`, `canPromote`: what the reference's app lets one
 *   do, worked out from roles and members; the reader shows the role.
 * - `reminders`, `hasReminders`, `assignee`, `attachmentCount`,
 *   `commentCount`: not in the reader's task view (title, notes, dates,
 *   flag, tags, sub-tasks, recurrence, state).
 * - `listId`, `parentId`, `parentTitle`: where a task sits, which the
 *   comparison already checks by where it finds it.
 * - `timeZone`: the reference device's zone, not data.
 */

import { readFileSync } from 'node:fs';

type Json = any;

const problems: string[] = [];

/** JSON with object keys sorted, so key order doesn't count. */
function canonical(v: unknown): string {
  return JSON.stringify(v, (_k, x) =>
    x !== null && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  );
}

function same(what: string, ref: unknown, ours: unknown): void {
  const a = canonical(ref);
  const b = canonical(ours);
  if (a !== b) problems.push(`${what}: reference ${a}, reader ${b}`);
}

function recurrence(r: Json): Json {
  if (r === null || r === undefined) return null;
  return { rule: r.rule, start: r.start, ends: r.ends ?? null, fromCompletion: r.fromCompletion };
}

function compareSub(where: string, ref: Json, ours: Json): void {
  same(`${where} id`, ref.id, ours.id);
  same(`${where} title`, ref.title, ours.title);
  same(`${where} notes`, ref.notes, ours.notes);
  same(`${where} state`, ref.status, ours.status);
  if ('done' in ref) same(`${where} done`, ref.done, ours.done);
  same(`${where} flagged`, ref.flagged, ours.flagged);
  same(`${where} tags`, ref.tags, ours.tags);
  same(`${where} planned for`, ref.plannedFor, ours.plannedFor);
  same(`${where} deadline`, ref.deadline, ours.deadline);
  if ('recurrence' in ref) same(`${where} recurrence`, recurrence(ref.recurrence), recurrence(ours.recurrence));
  if ('repeats' in ref) same(`${where} repeats`, ref.repeats, ours.recurrence !== null);
  if ('hasNotes' in ref) same(`${where} has notes`, ref.hasNotes, ours.notes !== null);
}

function compareTasks(where: string, ref: Json[], ours: Json[]): void {
  same(`${where}: titles in order`, ref.map((t) => t.title), ours.map((t) => t.title));
  ref.forEach((t, i) => {
    const o = ours[i];
    if (o === undefined) return;
    const w = `${where} "${t.title}"`;
    compareSub(w, t, o);
    same(`${w} sub-task titles`, t.subtasks.map((s: Json) => s.title), o.subtasks.map((s: Json) => s.title));
    t.subtasks.forEach((s: Json, j: number) => o.subtasks[j] && compareSub(`${w} / "${s.title}"`, s, o.subtasks[j]));
  });
}

function view(refFile: string, oursFile: string): void {
  const ref = JSON.parse(readFileSync(refFile, 'utf8'));
  const ours = JSON.parse(readFileSync(oursFile, 'utf8'));
  same('user id', ref.userId, ours.userId);
  same('lists in order', ref.lists.map((l: Json) => l.list.name), ours.lists.map((l: Json) => l.list.name));
  ref.lists.forEach((rl: Json, i: number) => {
    const ol = ours.lists[i];
    if (ol === undefined) return;
    const w = `list "${rl.list.name}"`;
    same(`${w} id`, rl.list.id, ol.list.id);
    same(`${w} archived`, rl.list.archived, ol.list.archived);
    same(`${w} Inbox`, rl.list.inbox, ol.list.inbox);
    same(`${w} my role`, rl.list.myRole, ol.list.role);
    same(`${w} open tasks`, rl.list.openTasks, ol.tasks.length);
    compareTasks(`${w} open`, rl.tasks, ol.tasks);
    compareTasks(`${w} done`, rl.done, ol.done);
    same(`${w} extensions`, rl.extensions, ol.extensions);
  });
}

function writes(refFile: string, args: string[]): void {
  const ref = JSON.parse(readFileSync(refFile, 'utf8'));
  const all = (l: Json): Json[] => [...l.tasks, ...l.done];
  const find = (id: string): Json | undefined => {
    for (const l of ref.lists) for (const t of all(l)) if (t.id === id) return t;
    return undefined;
  };
  for (let i = 0; i < args.length; i += 2) {
    const [flag, value] = [args[i]!, args[i + 1]!];
    if (flag === '--added') {
      const [list, title] = value.split('=') as [string, string];
      const l = ref.lists.find((x: Json) => x.list.name === list);
      const last = l?.tasks.at(-1);
      same(`the task added to "${list}", last of its open tasks`, title, last?.title);
    } else if (flag === '--done') {
      const t = find(value);
      same(`the state of ${value} ("${t?.title}")`, 'Done', t?.status);
      const l = ref.lists.find((x: Json) => x.done.some((d: Json) => d.id === value));
      same(`${value} among its list's done tasks`, true, l !== undefined);
    } else if (flag === '--next') {
      const [id, date] = value.split('=') as [string, string];
      const t = find(id);
      same(`the repeating task ${id} ("${t?.title}"): open`, 'Open', t?.status);
      same(`the repeating task ${id}: planned for`, date, t?.plannedFor);
    } else {
      throw new Error(`no option ${flag}`);
    }
  }
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === 'view' && rest.length === 2) view(rest[0]!, rest[1]!);
else if (mode === 'writes' && rest.length >= 1) writes(rest[0]!, rest.slice(1));
else {
  console.error('usage: compare.ts view <reference.json> <reader.json> | writes <reference.json> --added L=T --done ID --next ID=DATE');
  process.exit(2);
}
for (const p of problems) console.log(`MISMATCH ${p}`);
console.log(problems.length === 0 ? `compare ${mode}: all agree` : `compare ${mode}: ${problems.length} mismatches`);
process.exit(problems.length === 0 ? 0 : 1);
