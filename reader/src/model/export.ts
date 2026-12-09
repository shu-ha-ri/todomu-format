/**
 * Todomu's own export file (1-model.md §1.17.1), read only as far as a
 * reader needs: the format and version checks, and the lists, tasks and
 * documents it holds. Keys this reader doesn't know are ignored.
 *
 * Browser-safe: no Node APIs.
 */

export const EXPORT_FORMAT = 'todomu-export';
export const EXPORT_VERSION = 1;

export class ExportRefused extends Error {
  readonly reason: 'not-json' | 'format' | 'version' | 'shape';
  constructor(reason: ExportRefused['reason'], detail: string) {
    super(`${reason}: ${detail}`);
    this.reason = reason;
  }
}

export interface ExportTask {
  readonly id: string;
  readonly parent: string | null;
  readonly title: string;
  readonly notes: string | null;
  readonly state: 'open' | 'done' | 'letGo';
  readonly closedAt: string | null;
  readonly planned: string | null;
  readonly deadline: string | null;
  readonly repeat: { readonly rrule: string; readonly start: string; readonly fromCompletion: boolean } | null;
  readonly reminders: readonly { readonly of: 'planned' | 'deadline'; readonly minutesBefore: number }[];
  readonly flagged: boolean;
  readonly tags: readonly string[];
  readonly comments: readonly { readonly author: string | null; readonly mine: boolean; readonly text: string; readonly writtenAt: string }[];
  readonly files: readonly { readonly name: string; readonly mediaType: string; readonly size: number }[];
  readonly createdAt: string;
}

export interface ExportDocument {
  readonly id: string;
  readonly title: string;
  readonly notes: string | null;
  readonly kind: string;
  readonly validUntil: string | null;
  readonly renewsOn: string | null;
  readonly cancelBy: string | null;
  readonly tags: readonly string[];
  readonly tasks: readonly string[];
  /** `text` is left out when the file has none. */
  readonly files: readonly { readonly name: string; readonly mediaType: string; readonly size: number; readonly text?: string }[];
}

export interface ExportList {
  readonly id: string;
  readonly name: string;
  readonly kind: 'tasks' | 'vault';
  readonly icon: string;
  readonly color: string | null;
  readonly archived: boolean;
  readonly quickList: boolean;
  readonly tasks: readonly ExportTask[];
  readonly documents: readonly ExportDocument[];
}

export interface ExportFile {
  readonly format: typeof EXPORT_FORMAT;
  readonly version: number;
  readonly exportedAt: string;
  readonly core: string;
  readonly lists: readonly ExportList[];
}

type Obj = Record<string, unknown>;

function obj(v: unknown, what: string): Obj {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new ExportRefused('shape', `${what} isn't an object`);
  return v as Obj;
}

function arr(v: unknown, what: string): unknown[] {
  if (!Array.isArray(v)) throw new ExportRefused('shape', `${what} isn't a list`);
  return v;
}

function pickKnown<T>(o: Obj, keys: readonly string[]): T {
  return Object.fromEntries(keys.filter((k) => k in o).map((k) => [k, o[k]])) as T;
}

const TASK_KEYS = [
  'id', 'parent', 'title', 'notes', 'state', 'closedAt', 'planned', 'deadline', 'repeat', 'reminders', 'flagged',
  'tags', 'comments', 'files', 'createdAt',
];
const DOCUMENT_KEYS = ['id', 'title', 'notes', 'kind', 'validUntil', 'renewsOn', 'cancelBy', 'tags', 'tasks', 'files'];
const LIST_KEYS = ['id', 'name', 'kind', 'icon', 'color', 'archived', 'quickList'];

/**
 * Reads an export file's text. Refuses a `format` other than
 * `"todomu-export"` and a `version` above 1; ignores keys it doesn't know.
 */
export function readExport(text: string): ExportFile {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new ExportRefused('not-json', String(e));
  }
  const top = obj(json, 'the file');
  if (top['format'] !== EXPORT_FORMAT) throw new ExportRefused('format', JSON.stringify(top['format']));
  const version = top['version'];
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) {
    throw new ExportRefused('shape', `version ${JSON.stringify(version)}`);
  }
  if (version > EXPORT_VERSION) throw new ExportRefused('version', String(version));
  const lists = arr(top['lists'], 'lists').map((l, i) => {
    const o = obj(l, `list ${i}`);
    return {
      ...pickKnown<Omit<ExportList, 'tasks' | 'documents'>>(o, LIST_KEYS),
      tasks: arr(o['tasks'] ?? [], 'tasks').map((t) => pickKnown<ExportTask>(obj(t, 'a task'), TASK_KEYS)),
      documents: arr(o['documents'] ?? [], 'documents').map((d) => pickKnown<ExportDocument>(obj(d, 'a document'), DOCUMENT_KEYS)),
    } as ExportList;
  });
  return {
    format: EXPORT_FORMAT,
    version,
    exportedAt: String(top['exportedAt']),
    core: String(top['core']),
    lists,
  };
}
