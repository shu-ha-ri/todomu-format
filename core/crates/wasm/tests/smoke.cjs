// Node smoke test for the wasm binding (scripts/smoke-wasm.sh).
// The Swift and Kotlin smoke tests run the same steps.
"use strict";
const assert = require("node:assert/strict");
const core = require(process.argv[2]);

// Same seed, same id on every platform (pinned in core/crates/client/tests).
assert.equal(
  core.userIdForSeed(new Uint8Array(32).fill(7)),
  "3a222b83a12e6e23041017a9373dcbfed9caef65da2c6b285860edb4da4f4a0a",
);

const client = new core.Client(core.newDeviceId(), core.newIdentitySeed(), "Europe/Berlin");
assert.equal(client.userId.length, 64);
// en-CA formats dates as YYYY-MM-DD.
const today = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Berlin" }).format(new Date());

const list = client.createList("Home");
const milk = client.addTask(list, "Buy milk");
client.addSubtask(milk, "Oat milk");
client.setPlannedFor(milk, today);

assert.deepEqual(client.lists().map((l) => l.name), ["Quick List", "Home"]);
assert.deepEqual(client.lists().map((l) => l.inbox), [true, false]);
const inbox = client.inbox();
assert.equal(inbox, client.lists()[0].id);
assert.throws(() => client.renameList(inbox, "Stuff"), { name: "InboxFixed" });
{
  const copy = client.duplicateTask(milk);
  const moved = client.moveTaskToList(copy, inbox);
  assert.equal(client.task(moved).listId, inbox);
  const link = client.taskLink(moved);
  assert.ok(link.startsWith("https://todomu.app/task#"));
  assert.deepEqual(client.openTaskLink(link), { list: inbox, task: moved, found: true });
  assert.equal(client.openTaskLink("hello"), null);
  client.deleteTask(moved);
}
const focus = client.today().rest;
assert.deepEqual(focus.map((e) => e.task.title), ["Buy milk"]);
assert.deepEqual(focus[0].task.subtasks.map((s) => s.title), ["Oat milk"]);
assert.equal(focus[0].task.plannedFor, today);
assert.equal(focus[0].task.notes, null);
assert.equal(client.badgeCount(), 1);

client.complete(milk);
assert.equal(client.task(milk).status, "Done");
assert.equal(client.badgeCount(), 0);

// Reminders: planned on the device (a web page can show them only while open).
const call = client.addTask(list, "Call the bank");
client.setPlannedFor(call, "2099-01-01T09:00");
const halfHour = { base: "PlannedFor", minutesBefore: 30 };
client.setReminders(call, [halfHour]);
assert.deepEqual(client.task(call).reminders, [halfHour]);
const plan = client.reminderPlan(24 * 365 * 100, 64);
assert.equal(plan.notifications.length, 1);
assert.equal(plan.notifications[0].atMs, 4070935800000);
assert.deepEqual(plan.notifications[0].items.map((i) => i.task.title), ["Call the bank"]);
assert.equal(plan.notifications[0].items[0].due, "2099-01-01T09:00");
assert.throws(() => client.setReminders(call, [{ base: "Soon" }]), { name: "InvalidInput" });
// The reminders editor: when each goes off, and what to offer.
const times = client.reminderTimes(call, [halfHour]);
assert.deepEqual(times.reminders, [{ reminder: halfHour, firesAt: "2099-01-01T08:30", past: false }]);
assert.deepEqual(times.choices.map((c) => c.reminder.minutesBefore), [0, 5, 15, 30, 60, 120, 1440, 2880, 10080]);
assert.deepEqual(times.choices[3], { reminder: halfHour, taken: true, firesAt: "2099-01-01T08:30", past: false });
client.setPlannedFor(call, "2001-01-01");
assert.deepEqual(client.reminderTimes(call, [halfHour]).reminders[0].past, true);
client.setPlannedFor(call, "2099-01-01T09:00");
client.setAllDayReminderTime("07:30");
assert.equal(client.allDayReminderTime, "07:30");

// Sharing: contact links, invitations, members, a share link, a guest.
const base = "https://todomu.app";
const other = new core.Client(core.newDeviceId(), core.newIdentitySeed(), "Europe/Berlin");
const contactLink = other.newContactLink(" Anna ", base);
const contact = contactLink.url;
assert.ok(contact.startsWith("https://todomu.app/contact#"));
const [shown] = other.contactLinks();
assert.deepEqual({ ...shown, made: "" }, { id: contactLink.id, name: "Anna", made: "", stopped: false });
assert.match(shown.made, /^\d{4}-\d{2}-\d{2}$/);
assert.equal(other.contactLinkUrl(contactLink.id, base), contact);
assert.throws(() => other.newContactLink("  ", base), { name: "InvalidInput" });
client.addMember(list, contact, "Editor");
assert.deepEqual(client.members(list).map((m) => m.role), ["Owner", "Editor"]);
assert.deepEqual(client.members(list).map((m) => m.invited), [false, true]);
assert.deepEqual(other.invitations(), []);
assert.throws(() => other.acceptInvitation(list), { name: "InvalidInput" });
assert.throws(() => other.declineInvitation(list), { name: "InvalidInput" });
other.stopContactLink(contactLink.id);
assert.deepEqual(other.contactLinks().map((l) => l.stopped), [true]);
assert.throws(() => other.contactLinkUrl(contactLink.id, base), { name: "InvalidInput" });
assert.equal(other.join(client.invitationLink(list, base)), list);
client.setAssignee(call, { type: "Member", userId: other.userId });
assert.deepEqual(client.task(call).assignee, { type: "Member", userId: other.userId });
assert.throws(() => client.addMember(list, contact, "Boss"), { name: "InvalidInput" });
const link = client.createShareLink(list, "Babysitter", base);
assert.deepEqual(client.shareLinks(list).map((l) => l.id), [link.id]);
const guest = core.Client.guest(core.newDeviceId(), link.url, "Europe/Berlin");
assert.equal(guest.userId, "");
guest.free();
other.free();

// Repeating: every other week on Monday and Thursday, three times.
const series = {
  rule: { type: "Weekly", interval: 2, weekdays: ["Mon", "Thu"] },
  start: "2099-01-05",
  fromCompletion: false,
  ends: { type: "Count", count: 3 },
};
assert.deepEqual(core.recurrenceDates(series, "2099-01-01", 10), ["2099-01-05", "2099-01-08", "2099-01-19"]);
client.setRecurrence(call, series);
assert.deepEqual(client.task(call).recurrence, series);
assert.equal(client.task(call).plannedFor, "2099-01-05T09:00");
client.setRecurrence(call, null);
assert.equal(client.task(call).recurrence, null);

// The editors' rules: the quick days on Tuesday 10 November 2026, and the
// field names of the other answers.
assert.deepEqual(core.whenChoices("2026-11-10", null), [
  { id: "Today", value: "2026-11-10" },
  { id: "Tomorrow", value: "2026-11-11" },
  { id: "Weekend", value: "2026-11-14" },
  { id: "NextWeek", value: "2026-11-16" },
]);
assert.deepEqual(core.whenForm("2026-11-05T03:00[Asia/Tokyo]", "2026-11-10T14:05", "Europe/Berlin"), {
  day: "2026-11-04",
  time: "19:00",
  timed: true,
});
assert.equal(
  core.whenPicked("2026-11-04", "19:00", "2026-11-05T03:00[Asia/Tokyo]", "Europe/Berlin"),
  "2026-11-05T03:00[Asia/Tokyo]",
);
assert.equal(core.whenPicked("2026-11-20", undefined, undefined, "Europe/Berlin"), "2026-11-20");
assert.deepEqual(core.repeatDefaults("2026-11-10", null), {
  start: "2026-11-10",
  weekday: "Tue",
  day: 10,
  month: 11,
  nthWeekday: "Mon",
  until: "2026-11-10",
  count: 10,
  maxInterval: 99,
  maxCount: 999,
  nth: [1, 2, 3, 4, -1],
});
assert.deepEqual(core.repeatPreview(series, "2099-01-08"), ["2099-01-08", "2099-01-19"]);
assert.throws(() => core.whenChoices("tomorrow", null), { name: "InvalidInput" });

// Dates typed in a title (docs/adr/0037): read, and added.
assert.deepEqual(core.typedTask("Call mum tomorrow 5pm", "2099-01-08T10:00", []), {
  title: "Call mum",
  plannedFor: "2099-01-09T17:00",
  deadline: null,
  recurrence: null,
  parts: [
    { start: 9, end: 17, text: "tomorrow", kind: "Planned" },
    { start: 18, end: 21, text: "5pm", kind: "Planned" },
  ],
});
assert.equal(core.typedTask("Read 1984", "2099-01-08T10:00", []).parts.length, 0);
const typed = client.addTypedTask(list, "Report by 2099-02-03", [], undefined);
assert.equal(client.task(typed).title, "Report");
assert.equal(client.task(typed).deadline, "2099-02-03");
client.deleteTask(typed);

// Sub-tasks (docs/adr/0023): a sub-task's fields, its parent's name, and
// moving a task under another task and back.
const trip = client.addTask(list, "Plan the trip");
const pack = client.addTask(list, "Pack");
const train = client.addSubtask(trip, "Book the train");
client.setPlannedFor(train, "2099-02-01");
client.setDeadline(train, "2099-02-03");
client.setNotes(train, "Window seat");
assert.deepEqual(client.task(trip).subtasks, [
  {
    id: train,
    title: "Book the train",
    done: false,
    status: "Open",
    plannedFor: "2099-02-01",
    deadline: "2099-02-03",
    assignee: null,
    hasNotes: true,
    notes: "Window seat",
    repeats: false,
    hasReminders: false,
    canPromote: true,
    tags: [],
    flagged: false,
  },
]);
assert.equal(client.task(train).parentId, trip);
// Flagging (docs/adr/0039).
client.setFlagged(train, true);
assert.equal(client.task(train).flagged, true);
assert.equal(client.task(trip).subtasks[0].flagged, true);
client.setFlagged(train, false);
assert.equal(client.task(train).flagged, false);
assert.equal(client.task(train).parentTitle, "Plan the trip");
assert.equal(client.task(trip).parentId, null);
assert.deepEqual(client.parentChoices(pack, "trip"), [{ id: trip, title: "Plan the trip" }]);
client.makeSubtaskOf(pack, trip);
assert.equal(client.task(pack).parentId, trip);
assert.deepEqual(client.deleteInfo(trip), { subtaskAlone: false, subtasks: 2, ask: true });
client.promoteToTask(pack);
assert.equal(client.task(pack).parentId, null);

assert.throws(() => client.complete("not-an-id"), { name: "InvalidInput" });
assert.throws(() => client.complete(core.newDeviceId()), { name: "UnknownTask" });

// Sync: the core hands out the request; the app would fetch() it.
const step = client.syncStart("https://sync.example.org");
assert.equal(step.type, "Send");
assert.equal(step.request.method, "POST");
assert.equal(step.request.url, "https://sync.example.org/v1/auth/challenge");
assert.ok(step.request.body instanceof Uint8Array && step.request.body.length > 0);
const done = client.syncNetworkError();
assert.equal(done.type, "Done");
assert.equal(done.report.problem.kind, "Network");
assert.equal(client.watchRequest(), null);

client.free();

// Storage: the app keeps the records (IndexedDB in the browser; a Map here).
const disk = new Map();
const store = (writes) => {
  for (const w of writes) {
    if (w.value === null) disk.delete(w.name);
    else disk.set(w.name, w.value);
  }
};
const storedSeed = core.newIdentitySeed();
const first = core.Client.openRecords(storedSeed, "Europe/Berlin", []);
const deviceId = first.deviceId;
const kept = first.createList("Kept");
first.addTask(kept, "Survives");
const writes = first.takeWrites();
assert.ok(writes.length > 0 && writes.every((w) => w.value instanceof Uint8Array));
store(writes);
assert.deepEqual(first.takeWrites(), []);
first.free();

const records = [...disk].map(([name, value]) => ({ name, value }));
const reopened = core.Client.openRecords(storedSeed, "Europe/Berlin", records);
assert.equal(reopened.deviceId, deviceId);
assert.deepEqual(reopened.lists().map((l) => l.name), ["Quick List", "Kept"]);
assert.deepEqual(reopened.listTasks(kept).map((t) => t.title), ["Survives"]);
reopened.free();
assert.throws(
  () => core.Client.openRecords(new Uint8Array(32).fill(7), "Europe/Berlin", records),
  { name: "Storage" },
);
console.log(`JS (wasm) smoke test passed (core ${core.coreVersion()})`);
