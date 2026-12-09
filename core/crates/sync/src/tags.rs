//! Tags on tasks (docs/adr/0038). Each tag is a field of its own in the
//! task's list log, so the people in the list see it; its name is mine
//! over all my lists.

use crate::op::{OpKind, TaskField};
use crate::workspace::{CommandError, Env, Workspace};
use todomu_model::*;

impl<E: Env> Workspace<E> {
    /// Puts tag `name` on `task` and returns the name it got: `name` as
    /// [`tag_name`] writes it, spelled as a tag of mine with that name
    /// already is, in any case. Nothing is written if the task has it.
    pub fn add_tag(&mut self, task: TaskId, name: &str) -> Result<String, CommandError> {
        let name = tag_name(name).ok_or(CommandError::InvalidTag)?;
        Ok(self
            .set_tags_with(task, |tags| {
                if !tags.iter().any(|t| tag_key(t) == tag_key(&name)) {
                    tags.push(name.clone());
                }
            })?
            .into_iter()
            .find(|t| tag_key(t) == tag_key(&name))
            .expect("just added"))
    }

    /// Takes tag `name` (in any case) off `task`. Nothing is written if
    /// the task doesn't have it.
    pub fn remove_tag(&mut self, task: TaskId, name: &str) -> Result<(), CommandError> {
        let key = tag_key(&tag_name(name).ok_or(CommandError::InvalidTag)?);
        self.set_tags_with(task, |tags| tags.retain(|t| tag_key(t) != key))?;
        Ok(())
    }

    /// Gives `task` exactly the tags `names` (an import's labels, say):
    /// one write for each tag that changes, all in one op. Returns the
    /// task's tags as named, by name ignoring case. Refused as a whole if
    /// any name is no tag name.
    pub fn set_tags(
        &mut self,
        task: TaskId,
        names: &[String],
    ) -> Result<Vec<String>, CommandError> {
        let names = names
            .iter()
            .map(|n| tag_name(n).ok_or(CommandError::InvalidTag))
            .collect::<Result<Vec<_>, _>>()?;
        self.set_tags_with(task, |tags| *tags = names)
    }

    /// Changes `task`'s tags by `change` and writes what changed, spelling
    /// a new tag as an existing one of mine. Returns the tags after.
    fn set_tags_with(
        &mut self,
        task: TaskId,
        change: impl FnOnce(&mut Vec<String>),
    ) -> Result<Vec<String>, CommandError> {
        let snapshot = self.snapshot();
        let t = snapshot.task(task).ok_or(CommandError::UnknownTask)?;
        // Refused even when nothing would change (docs/adr/0053).
        self.check_not_viewer(t.list_id)?;
        let before: Vec<String> = t.tags.iter().map(|g| g.name.clone()).collect();
        let mut after = before.clone();
        change(&mut after);
        let known = snapshot.all_tags();
        let spell = |name: &String| {
            known
                .iter()
                .find(|k| tag_key(k) == tag_key(name))
                .unwrap_or(name)
                .clone()
        };
        let mut wanted: Vec<String> = Vec::new();
        for name in after.iter().map(spell) {
            if !wanted.iter().any(|w| tag_key(w) == tag_key(&name)) {
                wanted.push(name);
            }
        }
        let has = |list: &[String], name: &String| list.iter().any(|n| tag_key(n) == tag_key(name));
        let mut fields: Vec<TaskField> = before
            .iter()
            .filter(|n| !has(&wanted, n))
            .map(|n| TaskField::Tag {
                name: n.clone(),
                on: false,
            })
            .collect();
        fields.extend(
            wanted
                .iter()
                .filter(|n| !has(&before, n))
                .map(|n| TaskField::Tag {
                    name: n.clone(),
                    on: true,
                }),
        );
        if !fields.is_empty() {
            self.commit(t.list_id, |_| OpKind::UpdateTask { task, fields })?;
        }
        wanted.sort_by_key(|n| tag_key(n));
        Ok(wanted)
    }

    /// Writes `from`'s tags onto `to` in `list`, alone in their op as
    /// adding them does (a copy or a move, docs/adr/0027).
    pub(crate) fn copy_tags(
        &mut self,
        list: ListId,
        from: &Task,
        to: TaskId,
    ) -> Result<(), CommandError> {
        if from.tags.is_empty() {
            return Ok(());
        }
        let fields = from
            .tags
            .iter()
            .map(|t| TaskField::Tag {
                name: t.name.clone(),
                on: true,
            })
            .collect();
        self.commit(list, |_| OpKind::UpdateTask { task: to, fields })?;
        Ok(())
    }
}
