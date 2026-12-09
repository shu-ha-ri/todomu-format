//! Changing a task's parent through commands (docs/adr/0023, stage 4):
//! what each command writes, where the task lands, and what it refuses.
//! How a tree is read from the writes is `replica_tree.rs`.

mod common;

use chrono::NaiveDate;
use common::*;
use todomu_model::*;
use todomu_sync::*;

/// What `f` wrote to `list`, in order.
fn written(d: &mut Dev, list: ListId, f: impl FnOnce(&mut Dev)) -> Vec<OpKind> {
    let before = d.pending_ops(list).len();
    f(d);
    d.pending_ops(list)
        .into_iter()
        .skip(before)
        .map(|op| op.kind)
        .collect()
}

/// The fields of an update of `task`. Panics on anything else.
fn update(kind: &OpKind, task: TaskId) -> &[TaskField] {
    match kind {
        OpKind::UpdateTask { task: t, fields } if *t == task => fields,
        other => panic!("not an update of {task:?}: {other:?}"),
    }
}

fn subtasks(d: &Dev, parent: TaskId) -> Vec<String> {
    let s = d.snapshot();
    s.subtasks(parent).iter().map(|t| t.title.clone()).collect()
}

/// Every top-level task of `list`, in display order.
fn top_level(d: &Dev, list: ListId) -> Vec<String> {
    let s = d.snapshot();
    let mut top: Vec<&Task> = s
        .tasks
        .iter()
        .filter(|t| t.list_id == list && t.parent.is_none())
        .collect();
    top.sort_by(|a, b| sibling_order(a, b));
    top.iter().map(|t| t.title.clone()).collect()
}

fn task(d: &Dev, id: TaskId) -> Task {
    d.snapshot().task(id).cloned().expect("shown")
}

fn today() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 4).unwrap()
}

#[test]
fn make_subtask_of_writes_one_op_and_goes_last() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    a.add_task(list, Some(trip), "Book").unwrap();
    a.add_task(list, Some(trip), "Pack").unwrap();
    let passport = a.add_task(list, None, "Passport").unwrap();

    let ops = written(&mut a, list, |a| a.make_subtask_of(passport, trip).unwrap());
    assert_eq!(ops.len(), 1);
    // The parent and the position, nothing else: an app without the field
    // drops this op whole and must lose no other edit with it.
    assert!(matches!(
        update(&ops[0], passport),
        [TaskField::Parent(Some(p)), TaskField::SortKey(_)] if *p == trip
    ));
    assert_eq!(subtasks(&a, trip), ["Book", "Pack", "Passport"]);
    assert_eq!(task(&a, passport).parent, Some(trip));
    assert_eq!(top_level(&a, list), ["Trip"]);

    // Already there: nothing to write.
    let again = written(&mut a, list, |a| a.make_subtask_of(passport, trip).unwrap());
    assert!(again.is_empty());
}

#[test]
fn a_demoted_task_keeps_its_subtasks_its_own() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    a.add_task(list, Some(trip), "Book").unwrap();
    let visa = a.add_task(list, None, "Visa").unwrap();
    let form = a.add_task(list, Some(visa), "Form").unwrap();
    a.add_task(list, Some(visa), "Photo").unwrap();

    let ops = written(&mut a, list, |a| a.make_subtask_of(visa, trip).unwrap());
    assert_eq!(ops.len(), 1, "its sub-tasks are not rewritten");
    update(&ops[0], visa);
    assert_eq!(subtasks(&a, trip), ["Book", "Visa", "Form", "Photo"]);
    assert_eq!(task(&a, form).parent, Some(trip));
    assert_eq!(task(&a, form).via, Some(visa));

    // They follow it when it is made a task again.
    a.promote_to_task(visa).unwrap();
    assert_eq!(subtasks(&a, trip), ["Book"]);
    assert_eq!(subtasks(&a, visa), ["Form", "Photo"]);
    assert_eq!(task(&a, form).via, None);
}

#[test]
fn make_subtask_of_refuses_itself_other_list_subtask_and_closed_parent() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let other_list = a.create_list("Work").unwrap();
    let task_ = a.add_task(list, None, "Passport").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    let step = a.add_task(list, Some(trip), "Book").unwrap();
    let ticked = a.add_task(list, None, "Ticked").unwrap();
    a.complete(ticked, noon(today()), Tz::UTC).unwrap();
    let let_go = a.add_task(list, None, "Let go").unwrap();
    a.let_go(let_go).unwrap();
    let elsewhere = a.add_task(other_list, None, "Report").unwrap();
    let deleted = a.add_task(list, None, "Deleted").unwrap();
    a.delete_task(deleted).unwrap();
    let unknown = TaskId::from_random_bytes([7; 16]);

    let ops = written(&mut a, list, |a| {
        use CommandError::*;
        assert_eq!(a.make_subtask_of(task_, task_), Err(ParentIsItself));
        assert_eq!(a.make_subtask_of(task_, elsewhere), Err(ParentInOtherList));
        assert_eq!(a.make_subtask_of(task_, step), Err(ParentIsSubtask));
        assert_eq!(a.make_subtask_of(task_, ticked), Err(ParentNotOpen));
        assert_eq!(a.make_subtask_of(task_, let_go), Err(ParentNotOpen));
        assert_eq!(a.make_subtask_of(task_, deleted), Err(UnknownTask));
        assert_eq!(a.make_subtask_of(task_, unknown), Err(UnknownTask));
        assert_eq!(a.make_subtask_of(unknown, trip), Err(UnknownTask));
    });
    assert!(ops.is_empty(), "a refusal writes nothing");
    assert!(a.pending_ops(other_list).iter().all(|op| !matches!(
        &op.kind,
        OpKind::UpdateTask { fields, .. } if fields.iter().any(|f| matches!(f, TaskField::Parent(_)))
    )));

    // Only the parent must be open. A ticked task can be moved.
    a.make_subtask_of(ticked, trip).unwrap();
    assert_eq!(subtasks(&a, trip), ["Book", "Ticked"]);
}

#[test]
fn promote_refuses_top_level_and_closed_subtasks() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    let ticked = a.add_task(list, Some(trip), "Book").unwrap();
    a.complete(ticked, noon(today()), Tz::UTC).unwrap();
    let let_go = a.add_task(list, Some(trip), "Insurance").unwrap();
    a.let_go(let_go).unwrap();
    let unknown = TaskId::from_random_bytes([7; 16]);

    let ops = written(&mut a, list, |a| {
        use CommandError::*;
        assert_eq!(a.promote_to_task(trip), Err(NotASubtask));
        // It would become a closed task and leave the list.
        assert_eq!(a.promote_to_task(ticked), Err(SubtaskNotOpen));
        assert_eq!(a.promote_to_task(let_go), Err(SubtaskNotOpen));
        assert_eq!(a.promote_to_task(unknown), Err(UnknownTask));
    });
    assert!(ops.is_empty(), "a refusal writes nothing");
    assert_eq!(subtasks(&a, trip), ["Book", "Insurance"]);
}

#[test]
fn promote_goes_right_after_its_parent() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let first = a.add_task(list, None, "First").unwrap();
    a.add_task(list, None, "Second").unwrap();
    let last = a.add_task(list, None, "Last").unwrap();
    let step = a.add_task(list, Some(first), "Step").unwrap();
    let end = a.add_task(list, Some(last), "End").unwrap();

    let ops = written(&mut a, list, |a| a.promote_to_task(step).unwrap());
    assert_eq!(ops.len(), 1);
    assert!(matches!(
        update(&ops[0], step),
        [TaskField::Parent(None), TaskField::SortKey(_)]
    ));
    assert_eq!(task(&a, step).parent, None);
    assert_eq!(top_level(&a, list), ["First", "Step", "Second", "Last"]);
    assert!(subtasks(&a, first).is_empty());

    // After the last task there is no next one to stay in front of.
    a.promote_to_task(end).unwrap();
    assert_eq!(
        top_level(&a, list),
        ["First", "Step", "Second", "Last", "End"]
    );
}

#[test]
fn reordering_a_shown_through_subtask_links_it_to_the_parent() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    let one = a.add_task(list, Some(trip), "One").unwrap();
    let two = a.add_task(list, Some(trip), "Two").unwrap();
    let visa = a.add_task(list, None, "Visa").unwrap();
    let form = a.add_task(list, Some(visa), "Form").unwrap();
    a.make_subtask_of(visa, trip).unwrap();
    assert_eq!(subtasks(&a, trip), ["One", "Two", "Visa", "Form"]);

    // The index counts the rows as shown. "Form" is a row, but it sits
    // where "Visa" is, so the new key is taken after "Visa".
    let ops = written(&mut a, list, |a| a.move_task(one, 3).unwrap());
    assert_eq!(ops.len(), 1);
    assert!(matches!(update(&ops[0], one), [TaskField::SortKey(_)]));
    assert_eq!(subtasks(&a, trip), ["Two", "Visa", "Form", "One"]);

    // "Form" is under "Trip" only through "Visa". Its new place is among
    // Trip's own sub-tasks, so the same op links it to "Trip".
    let ops = written(&mut a, list, |a| a.move_task(form, 1).unwrap());
    assert_eq!(ops.len(), 1);
    assert!(matches!(
        update(&ops[0], form),
        [TaskField::Parent(Some(p)), TaskField::SortKey(_)] if *p == trip
    ));
    assert_eq!(subtasks(&a, trip), ["Two", "Form", "Visa", "One"]);
    assert_eq!(task(&a, form).via, None);

    // From then on it is a plain reorder again.
    let ops = written(&mut a, list, |a| a.move_task(form, 0).unwrap());
    assert!(matches!(update(&ops[0], form), [TaskField::SortKey(_)]));
    assert_eq!(subtasks(&a, trip), ["Form", "Two", "Visa", "One"]);
    assert_eq!(task(&a, two).parent, Some(trip));
}

/// An app from before docs/adr/0023 has no parent field to write.
#[cfg(feature = "old-reader")]
#[test]
fn an_old_app_reorders_with_the_key_alone() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut old = device_of(1, 1);
    old.set_old_reader(true);
    let list = phone.create_list("Home").unwrap();
    let trip = phone.add_task(list, None, "Trip").unwrap();
    phone.add_task(list, Some(trip), "One").unwrap();
    let visa = phone.add_task(list, Some(trip), "Visa").unwrap();
    phone.promote_to_task(visa).unwrap();
    let form = phone.add_task(list, Some(visa), "Form").unwrap();
    old.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut old]);

    // The old app can't read that "Visa" was made a task, so it shows
    // "Form" under "Trip" through "Visa".
    assert_eq!(subtasks(&old, trip), ["One", "Visa", "Form"]);
    assert_eq!(task(&old, form).via, Some(visa));

    let ops = written(&mut old, list, |o| o.move_task(form, 0).unwrap());
    assert_eq!(ops.len(), 1);
    assert!(matches!(update(&ops[0], form), [TaskField::SortKey(_)]));
    assert_eq!(task(&old, form).via, Some(visa));

    // So "Form" stays with "Visa" for the others.
    net.settle(&mut [&mut phone, &mut old]);
    assert_eq!(task(&phone, form).parent, Some(visa));
    assert_eq!(top_level(&phone, list), ["Trip", "Visa"]);
}

#[test]
fn delete_names_its_subtasks_then_deletes() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let trip = a.add_task(list, None, "Trip").unwrap();
    let book = a.add_task(list, Some(trip), "Book").unwrap();
    let visa = a.add_task(list, None, "Visa").unwrap();
    let form = a.add_task(list, Some(visa), "Form").unwrap();
    let papers = a.add_task(list, None, "Papers").unwrap();
    let copy = a.add_task(list, Some(papers), "Copy").unwrap();
    a.make_subtask_of(visa, trip).unwrap();
    a.make_subtask_of(papers, trip).unwrap();

    // A sub-task takes along what is shown through it, and no more.
    let ops = written(&mut a, list, |a| a.delete_task(papers).unwrap());
    assert_eq!(ops.len(), 2);
    assert_eq!(
        update(&ops[0], papers),
        [TaskField::DeletedWith(vec![copy])]
    );
    assert_eq!(update(&ops[1], papers), [TaskField::Deleted(true)]);
    assert_eq!(subtasks(&a, trip), ["Book", "Visa", "Form"]);

    // A task takes along every sub-task shown under it. Two writes on the
    // deleted task, none on the sub-tasks.
    let ops = written(&mut a, list, |a| a.delete_task(trip).unwrap());
    assert_eq!(ops.len(), 2);
    assert_eq!(
        update(&ops[0], trip),
        [TaskField::DeletedWith(vec![book, visa, form])]
    );
    assert_eq!(update(&ops[1], trip), [TaskField::Deleted(true)]);
    assert!(a.snapshot().tasks.is_empty());
}

#[test]
fn delete_without_subtasks_names_none_then_deletes() {
    let mut a = device(1);
    let list = a.create_list("Home").unwrap();
    let milk = a.add_task(list, None, "Milk").unwrap();

    // Both writes, always (docs/adr/0023): the empty list is the newest
    // word on what this delete took along.
    let ops = written(&mut a, list, |a| a.delete_task(milk).unwrap());
    assert_eq!(ops.len(), 2);
    assert_eq!(update(&ops[0], milk), [TaskField::DeletedWith(vec![])]);
    assert_eq!(update(&ops[1], milk), [TaskField::Deleted(true)]);
    assert!(a.snapshot().tasks.is_empty());
}

#[test]
fn ignored_links_are_cleared_before_a_parent_change() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    let list = phone.create_list("Home").unwrap();
    let a = phone.add_task(list, None, "A").unwrap();
    let b = phone.add_task(list, None, "B").unwrap();
    let c = phone.add_task(list, None, "C").unwrap();
    let d = phone.add_task(list, None, "D").unwrap();
    laptop.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut laptop]);

    // At the same time: A under B here, B under A there. The newer change
    // stands, so A's link is the ignored one.
    phone.make_subtask_of(a, b).unwrap();
    laptop.env_mut().now_ms += 60_000;
    laptop.make_subtask_of(b, a).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(task(&phone, a).parent, None);
    assert_eq!(task(&phone, b).parent, Some(a));

    // Any later parent change first writes "no parent" on A.
    phone.env_mut().now_ms += 120_000;
    let before = (task(&phone, a).parent, task(&phone, b).parent);
    let ops = written(&mut phone, list, |p| p.make_subtask_of(c, d).unwrap());
    assert_eq!(ops.len(), 2);
    assert_eq!(update(&ops[0], a), [TaskField::Parent(None)]);
    assert!(matches!(
        update(&ops[1], c),
        [TaskField::Parent(Some(p)), TaskField::SortKey(_)] if *p == d
    ));
    // Nothing changes on screen.
    assert_eq!((task(&phone, a).parent, task(&phone, b).parent), before);

    // Why: B is made a task again, on a device that knows of the cleanup.
    // Without it A's old link to B would count again and A would jump
    // under B.
    net.settle(&mut [&mut phone, &mut laptop]);
    laptop.env_mut().now_ms += 180_000;
    let ops = written(&mut laptop, list, |l| l.promote_to_task(b).unwrap());
    assert_eq!(ops.len(), 1, "nothing is left to clear");
    net.settle(&mut [&mut phone, &mut laptop]);
    for dev in [&phone, &laptop] {
        assert_eq!(task(dev, a).parent, None);
        assert_eq!(task(dev, b).parent, None);
        assert_eq!(task(dev, c).parent, Some(d));
    }
}

#[test]
fn making_a_task_again_clears_ignored_links_first() {
    let mut net = Net::default();
    let mut phone = device_of(1, 0);
    let mut laptop = device_of(1, 1);
    let list = phone.create_list("Home").unwrap();
    let a = phone.add_task(list, None, "A").unwrap();
    let b = phone.add_task(list, None, "B").unwrap();
    laptop.join_list(list, phone.user_id().unwrap());
    net.settle(&mut [&mut phone, &mut laptop]);

    // A under B here, B under A there: A's link is the ignored one.
    phone.make_subtask_of(a, b).unwrap();
    laptop.env_mut().now_ms += 60_000;
    laptop.make_subtask_of(b, a).unwrap();
    net.settle(&mut [&mut phone, &mut laptop]);
    assert_eq!(task(&phone, b).parent, Some(a));

    // B is made a task again as the first parent change after the loop.
    // Without the cleanup A's old link to B would count again.
    phone.env_mut().now_ms += 120_000;
    let ops = written(&mut phone, list, |p| p.promote_to_task(b).unwrap());
    assert_eq!(ops.len(), 2);
    assert_eq!(update(&ops[0], a), [TaskField::Parent(None)]);
    assert!(matches!(
        update(&ops[1], b),
        [TaskField::Parent(None), TaskField::SortKey(_)]
    ));
    net.settle(&mut [&mut phone, &mut laptop]);
    for dev in [&phone, &laptop] {
        assert_eq!(task(dev, a).parent, None);
        assert_eq!(task(dev, b).parent, None);
    }
}

/// Midday UTC on `date`: a tick then, from a device in UTC.
fn noon(date: NaiveDate) -> chrono::DateTime<chrono::Utc> {
    date.and_hms_opt(12, 0, 0).unwrap().and_utc()
}
