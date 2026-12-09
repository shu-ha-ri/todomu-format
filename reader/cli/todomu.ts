#!/usr/bin/env node
/**
 * todomu: a command-line reader and writer of Todomu lists, built on
 * src/account. Run with `node cli/todomu.ts <command> …` (or
 * `npm run cli -- <command> …`).
 *
 * State (identity, device id, clock, session, what it has read) lives in
 * `--state <dir>` (default `~/.todomu-reader`), files mode 0600. It never
 * prints a secret: no phrase, seed, recovery secret, session or key.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import {
  Account,
  AccountError,
  DEFAULT_RELAY,
  PAIRING_BASE,
  readDeviceState,
  startPairing,
  stateFromPhrase,
  takePairing,
  type DeviceState,
  type ListContents,
  type SubtaskOut,
  type TaskOut,
  type RecurrenceOut,
} from '../src/account/index.ts';
import { PhraseError } from '../src/keys/index.ts';
import { checkOrigin, fetchTransport, RelayError } from '../src/relay/client.ts';

const USAGE = `usage: todomu [--state <dir>] [--tz <zone>] <command> …

  signin --relay <origin> --phrase-file <file>   sign in with a recovery (or seed) phrase
  pair [--relay <origin>] [--base <base>] [--wait <seconds>]
                                                 become a new device: show a pairing link on
                                                 <base> (default ${PAIRING_BASE}), wait for a
                                                 device of mine to accept it at the relay
                                                 (default ${DEFAULT_RELAY}), then sync with the
                                                 relay that device named
  accept <pairing link>                          send my identity to a new device's link
  lists [--json]                                 my lists
  tasks <list name or id> [--json]               open tasks in order with sub-tasks, then done ones
  add <list name or id> <title>                  add a task at the end of a list
  complete <task id>                             complete a task (a repeating one moves on)
  dump                                           every list's contents as JSON

State: --state <dir>, default ~/.todomu-reader (files mode 0600).`;

class UsageError extends Error {}

// ---------------------------------------------------------------- state files

function stateDir(dir: string | undefined): string {
  return dir ?? join(homedir(), '.todomu-reader');
}

/** Writes a file only its owner can read, atomically. */
function writePrivate(path: string, text: string): void {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
}

function ensureDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
}

function loadState(dir: string): DeviceState | null {
  const p = join(dir, 'state.json');
  if (!existsSync(p)) return null;
  return readDeviceState(JSON.parse(readFileSync(p, 'utf8')));
}

function saveState(dir: string, state: DeviceState): void {
  ensureDir(dir);
  writePrivate(join(dir, 'state.json'), JSON.stringify(state));
}

function needState(dir: string): DeviceState {
  const s = loadState(dir);
  if (s === null) throw new UsageError(`not signed in (no state in ${dir}): run signin or pair first`);
  return s;
}

// ---------------------------------------------------------------- printing

function recurrenceText(r: RecurrenceOut | null): string | null {
  if (r === null) return null;
  const every = r.rule.interval === 1 ? '' : ` ${r.rule.interval}`;
  let what: string;
  switch (r.rule.type) {
    case 'Daily':
      what = `every${every} day${every ? 's' : ''}`;
      break;
    case 'Weekly':
      what = `every${every} week${every ? 's' : ''}${r.rule.weekdays.length ? ` on ${r.rule.weekdays.join(', ')}` : ''}`;
      break;
    case 'Monthly':
      what = `every${every} month${every ? 's' : ''} (${JSON.stringify(r.rule.day)})`;
      break;
    case 'Yearly':
      what = `every${every} year${every ? 's' : ''} in month ${r.rule.month} (${JSON.stringify(r.rule.day)})`;
      break;
  }
  const ends = r.ends === null ? '' : r.ends.type === 'Until' ? `, until ${r.ends.date}` : `, ${r.ends.n} times`;
  return `${what} from ${r.start}${ends}${r.fromCompletion ? ', counted from completion' : ''}`;
}

function box(t: SubtaskOut): string {
  return t.status === 'Open' ? '[ ]' : t.status === 'Done' ? '[x]' : '[-]';
}

function taskLines(t: SubtaskOut, indent: string): string[] {
  const head = [`${indent}${box(t)} ${t.title}`];
  if (t.flagged) head.push('(flagged)');
  for (const tag of t.tags) head.push(`#${tag}`);
  const out = [head.join('  ')];
  const more = `${indent}    `;
  out.push(`${more}id ${t.id}${t.status === 'LetGo' ? '  (let go)' : ''}`);
  if (t.notes !== null) for (const line of t.notes.split('\n')) out.push(`${more}| ${line}`);
  const dates: string[] = [];
  if (t.plannedFor !== null) dates.push(`planned ${t.plannedFor}`);
  if (t.deadline !== null) dates.push(`due ${t.deadline}`);
  if (dates.length) out.push(`${more}${dates.join('  ')}`);
  const rec = recurrenceText(t.recurrence);
  if (rec !== null) out.push(`${more}repeats ${rec}`);
  return out;
}

function printTask(t: TaskOut): void {
  for (const l of taskLines(t, '  ')) console.log(l);
  for (const s of t.subtasks) for (const l of taskLines(s, '      ')) console.log(l);
}

function printContents(c: ListContents): void {
  const marks = [c.list.inbox ? 'Inbox' : null, c.list.archived ? 'archived' : null].filter(Boolean).join(', ');
  console.log(`${c.list.name}${marks ? `  (${marks})` : ''}  ${c.list.id}`);
  console.log(`Open (${c.tasks.length})`);
  for (const t of c.tasks) printTask(t);
  console.log(`Done (${c.done.length})`);
  for (const t of c.done) printTask(t);
}

// ---------------------------------------------------------------- commands

interface Common {
  readonly dir: string;
  readonly tz: string;
}

function account(state: DeviceState, c: Common): Account {
  return new Account(state, fetchTransport(), { timeZone: c.tz });
}

async function withAccount<T>(c: Common, run: (a: Account) => Promise<T>): Promise<T> {
  const a = account(needState(c.dir), c);
  try {
    return await run(a);
  } finally {
    saveState(c.dir, a.state);
  }
}

function printNotes(a: Account): void {
  for (const n of a.notes) console.error(`note: list ${n.list}: ${n.note}`);
}

async function signin(c: Common, relay: string, phraseFile: string): Promise<void> {
  checkOrigin(relay);
  let state = stateFromPhrase(relay, readFileSync(phraseFile, 'utf8'));
  const old = loadState(c.dir);
  if (old !== null) {
    if (old.seed !== state.seed) throw new UsageError(`${c.dir} holds another identity: use another --state`);
    state = { ...old, origin: relay, recoverySecret: old.recoverySecret ?? state.recoverySecret };
  }
  saveState(c.dir, state);
  await withAccount(c, async (a) => {
    await a.signIn();
    await a.sync();
    printNotes(a);
    console.log(`Signed in as ${a.userId} on ${relay}: ${a.lists().length} lists.`);
  });
}

/**
 * Pairs as a new device (5-keys.md §5.3): the link is on `base` (it names
 * no relay), the blob is asked for at `relay`, and the device then syncs
 * with the origin in the payload (or `relay`, if that is empty).
 */
async function pair(c: Common, relay: string, base: string, waitS: number): Promise<void> {
  checkOrigin(relay);
  try {
    checkOrigin(base);
  } catch {
    throw new UsageError(`--base is a scheme and host, with no path and no / at the end: ${base}`);
  }
  if (loadState(c.dir) !== null) throw new UsageError(`${c.dir} is signed in already: use another --state`);
  ensureDir(c.dir);
  const { request, link } = startPairing(base);
  const reqFile = join(c.dir, 'pairing.json');
  writePrivate(reqFile, JSON.stringify({ relay, request }));
  console.log('Open this link on a device that is signed in, and accept it:');
  console.log(link);
  const until = Date.now() + waitS * 1000;
  for (;;) {
    const state = await takePairing(relay, fetchTransport(), request);
    if (state !== null) {
      rmSync(reqFile, { force: true });
      saveState(c.dir, state);
      break;
    }
    if (Date.now() > until) throw new UsageError(`no device accepted the link within ${waitS} s`);
    await new Promise((r) => setTimeout(r, 1000));
  }
  await withAccount(c, async (a) => {
    await a.signIn();
    await a.sync();
    printNotes(a);
    console.log(`Paired: signed in as ${a.userId} on ${a.relay.origin}: ${a.lists().length} lists.`);
  });
}

async function main(argv: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      state: { type: 'string' },
      tz: { type: 'string' },
      relay: { type: 'string' },
      base: { type: 'string' },
      'phrase-file': { type: 'string' },
      wait: { type: 'string' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [cmd, ...args] = positionals;
  if (values.help || cmd === undefined) {
    console.log(USAGE);
    return;
  }
  const c: Common = {
    dir: stateDir(values.state),
    tz: values.tz ?? process.env.TZ ?? Intl.DateTimeFormat().resolvedOptions().timeZone,
  };
  const need = (n: number, what: string): void => {
    if (args.length !== n) throw new UsageError(`${cmd} takes ${what}`);
  };
  switch (cmd) {
    case 'signin':
      need(0, '--relay <origin> --phrase-file <file>');
      if (values.relay === undefined || values['phrase-file'] === undefined) throw new UsageError('signin needs --relay and --phrase-file');
      return signin(c, values.relay, values['phrase-file']);
    case 'pair':
      need(0, 'only options');
      return pair(c, values.relay ?? DEFAULT_RELAY, values.base ?? PAIRING_BASE, Number(values.wait ?? 300));
    case 'accept':
      need(1, 'a pairing link');
      return withAccount(c, async (a) => {
        await a.acceptPairing(args[0]!);
        console.log('Sent. The new device signs in once it picks it up.');
      });
    case 'lists':
      need(0, 'nothing');
      return withAccount(c, async (a) => {
        await a.sync();
        printNotes(a);
        const lists = a.lists();
        if (values.json) return console.log(JSON.stringify(lists, null, 2));
        for (const l of lists) {
          const marks = [l.inbox ? 'Inbox' : null, l.archived ? 'archived' : null, l.role].filter(Boolean).join(', ');
          console.log(`${l.id}  ${l.name}${marks ? `  (${marks})` : ''}`);
        }
      });
    case 'tasks':
      need(1, 'a list name or id');
      return withAccount(c, async (a) => {
        await a.sync();
        printNotes(a);
        const contents = a.contents(args[0]!);
        if (values.json) return console.log(JSON.stringify(contents, null, 2));
        printContents(contents);
      });
    case 'dump':
      need(0, 'nothing');
      return withAccount(c, async (a) => {
        await a.sync();
        printNotes(a);
        console.log(JSON.stringify({ userId: a.userId, lists: a.everything() }, null, 2));
      });
    case 'add':
      need(2, 'a list and a title');
      return withAccount(c, async (a) => {
        await a.sync();
        const id = await a.addTask(args[0]!, args[1]!);
        console.log(values.json ? JSON.stringify({ id }) : `Added ${id}`);
      });
    case 'complete':
      need(1, 'a task id');
      return withAccount(c, async (a) => {
        await a.sync();
        const r = await a.completeTask(args[0]!);
        if (values.json) return console.log(JSON.stringify(r));
        console.log(r.next === null ? `Done: ${r.title}` : `Done: ${r.title}; next on ${r.next}`);
      });
    default:
      throw new UsageError(`no command ${cmd}\n\n${USAGE}`);
  }
}

main(process.argv.slice(2)).catch((e: unknown) => {
  // Only what is safe to show: a phrase error says where, never the word.
  if (e instanceof PhraseError) {
    console.error(
      `todomu: the phrase doesn't read (${e.reason}${e.firstUnknownWord === null ? '' : `, word ${e.firstUnknownWord}`})`,
    );
  } else if (e instanceof UsageError || e instanceof AccountError) {
    console.error(`todomu: ${e.message}`);
  } else if (e instanceof RelayError) {
    console.error(`todomu: ${e.message}`);
  } else if (e instanceof Error) {
    console.error(`todomu: ${e.name}: ${e.message}`);
  } else {
    console.error('todomu: failed');
  }
  process.exitCode = 1;
});
