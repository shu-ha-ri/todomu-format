//! My saved views (docs/adr/0051): data in my personal list, so every
//! device and app of mine shows the same ones. Only in `0x02` ops: on a
//! personal list still on `0x01` a write is refused with
//! [`CommandError::NeedsNewerApps`]. Nothing here logs a view's name or
//! what it shows.

use crate::op::ListField;
use crate::replica::saved_view_ok;
use crate::workspace::{CommandError, Env, Workspace};
use todomu_model::*;

impl<E: Env> Workspace<E> {
    /// My saved views in sidebar order: by sort key, then id. My own
    /// unsent changes included.
    pub fn views(&self) -> Vec<(ViewId, SavedView)> {
        let mut out: Vec<_> = self.personal().views().into_iter().collect();
        out.sort_by(|a, b| a.1.sort_key.cmp(&b.1.sort_key).then(a.0.cmp(&b.0)));
        out
    }

    /// View `id`, as stored.
    pub fn view(&self, id: ViewId) -> Result<SavedView, CommandError> {
        self.personal()
            .views()
            .remove(&id)
            .ok_or(CommandError::UnknownView)
    }

    /// Saves `view` as a new view, placed after my others (its sort key is
    /// set here), and returns its id. [`CommandError::InvalidView`] for a
    /// bad name or extension, or a 101st view.
    pub fn create_view(&mut self, mut view: SavedView) -> Result<ViewId, CommandError> {
        let last = self.views().last().map(|(_, v)| v.sort_key.clone());
        let entropy = u16::from_le_bytes(self.random());
        view.sort_key = FractionalIndex::between_jittered(last.as_ref(), None, entropy)?;
        let id = ViewId::from_random_bytes(self.random());
        self.write_view(id, Some(view), true)?;
        Ok(id)
    }

    /// Writes `view` over view `id`, all of it as given.
    pub fn update_view(&mut self, id: ViewId, view: SavedView) -> Result<(), CommandError> {
        self.view(id)?;
        self.write_view(id, Some(view), false)
    }

    /// Deletes view `id` on all my devices.
    pub fn delete_view(&mut self, id: ViewId) -> Result<(), CommandError> {
        self.view(id)?;
        self.write_view(id, None, false)
    }

    /// Moves view `id` before view `before` in the sidebar, or (`None`)
    /// after all the others. Only its sort key changes.
    pub fn move_view(&mut self, id: ViewId, before: Option<ViewId>) -> Result<(), CommandError> {
        let views = self.views();
        let mut view = views
            .iter()
            .find(|(v, _)| *v == id)
            .map(|(_, v)| v.clone())
            .ok_or(CommandError::UnknownView)?;
        if before == Some(id) {
            return Ok(());
        }
        let others: Vec<&(ViewId, SavedView)> = views.iter().filter(|(v, _)| *v != id).collect();
        let at = match before {
            None => others.len(),
            Some(b) => others
                .iter()
                .position(|(v, _)| *v == b)
                .ok_or(CommandError::UnknownView)?,
        };
        let lower = at.checked_sub(1).map(|i| &others[i].1.sort_key);
        let upper = others.get(at).map(|(_, v)| &v.sort_key);
        let entropy = u16::from_le_bytes(self.random());
        view.sort_key = FractionalIndex::between_jittered(lower, upper, entropy)?;
        self.write_view(id, Some(view), false)
    }

    fn write_view(
        &mut self,
        id: ViewId,
        view: Option<SavedView>,
        new: bool,
    ) -> Result<(), CommandError> {
        if let Some(v) = &view
            && (!saved_view_ok(v) || (new && self.personal().views().len() >= VIEWS_MAX))
        {
            return Err(CommandError::InvalidView);
        }
        self.write_personal(ListField::View { id, view })
    }
}

#[cfg(test)]
mod tests {
    use crate::op::*;
    use crate::replica::{Replica, views_permitted};
    use std::collections::BTreeMap;
    use todomu_model::*;

    const LIST: [u8; 16] = [1; 16];

    fn hlc(ms: u64) -> Hlc {
        Hlc {
            wall_ms: ms,
            counter: 0,
            device: DeviceId::from_random_bytes([2; 16]),
        }
    }

    fn op(ms: u64, fields: Vec<ListField>) -> Op {
        Op {
            hlc: hlc(ms),
            list: ListId::from_random_bytes(LIST),
            kind: OpKind::UpdateList { fields },
        }
    }

    fn personal_list() -> Op {
        Op {
            kind: OpKind::CreateList {
                fields: vec![ListField::Personal(true)],
            },
            ..op(1, vec![])
        }
    }

    fn view(name: &str) -> SavedView {
        SavedView {
            name: name.into(),
            sort_key: FractionalIndex::first(),
            lists: vec![],
            tags: vec![],
            dates: 0,
            flagged_only: false,
            state: 0,
            sort: 0,
            group: 0,
            extensions: BTreeMap::new(),
        }
    }

    fn id(n: u8) -> ViewId {
        ViewId::from_random_bytes([n; 16])
    }

    fn set(ms: u64, n: u8, v: Option<SavedView>) -> Op {
        op(ms, vec![ListField::View { id: id(n), view: v }])
    }

    fn names(r: &Replica) -> Vec<String> {
        r.personal().views().into_values().map(|v| v.name).collect()
    }

    #[test]
    fn the_newest_write_per_view_wins_in_any_order() {
        let ops = [
            personal_list(),
            set(10, 1, Some(view("Work"))),
            set(20, 1, Some(view("Work this week"))),
            set(15, 2, Some(view("Errands"))),
            set(30, 2, None),
            set(25, 2, Some(view("Errands, flagged"))),
        ];
        let mut a = Replica::new();
        ops.iter().for_each(|o| a.apply(o));
        let mut b = Replica::new();
        ops.iter().rev().for_each(|o| b.apply(o));
        assert_eq!(a, b);
        assert_eq!(names(&a), ["Work this week"]);
        // The delete stands as a tombstone, so an older write can't bring
        // the view back.
        assert_eq!(
            a.personal().views.get(&id(2)).map(|(_, v)| v.is_none()),
            Some(true)
        );
        // Two personal lists (made on two devices before they synced)
        // merge per view too.
        let other = ListId::from_random_bytes([9; 16]);
        a.apply(&Op {
            list: other,
            ..personal_list()
        });
        a.apply(&Op {
            list: other,
            ..set(40, 1, Some(view("Work, newest")))
        });
        assert_eq!(names(&a), ["Work, newest"]);
    }

    #[test]
    fn a_view_out_of_bounds_is_ignored_on_arrival() {
        let mut r = Replica::new();
        r.apply(&personal_list());
        r.apply(&set(10, 1, Some(view("Work"))));
        for bad in [" Work", "", &"x".repeat(51)] {
            r.apply(&set(20, 1, Some(view(bad))));
        }
        let mut ext = view("Work");
        ext.extensions.insert("energy".into(), vec![0x01]);
        r.apply(&set(20, 1, Some(ext)));
        let mut big = view("Work");
        let mut value = vec![0x59, 0x10, 0x01];
        value.extend(vec![0; 0x1001]);
        big.extensions.insert("example.app/big".into(), value);
        r.apply(&set(20, 1, Some(big)));
        assert_eq!(names(&r), ["Work"]);
    }

    #[test]
    fn at_most_100_views() {
        let mut r = Replica::new();
        r.apply(&personal_list());
        let hundred: Vec<ListField> = (0..100)
            .map(|n| ListField::View {
                id: id(n),
                view: Some(view("v")),
            })
            .collect();
        let all = op(10, hundred);
        assert!(views_permitted(&all, &r));
        r.apply(&all);
        let more = set(20, 200, Some(view("v")));
        assert!(!views_permitted(&more, &r));
        // Changing or deleting one is fine; then there's room again.
        assert!(views_permitted(&set(20, 5, Some(view("w"))), &r));
        assert!(views_permitted(&set(20, 5, None), &r));
        r.apply(&set(20, 5, None));
        assert!(views_permitted(&more, &r));
        // An invalid one doesn't count.
        r.apply(&more);
        assert!(!views_permitted(&set(30, 201, Some(view("v"))), &r));
        assert!(views_permitted(&set(30, 201, Some(view(""))), &r));
    }

    #[test]
    fn views_come_back_from_a_checkpoint_and_need_0x02() {
        let mut r = Replica::new();
        r.apply(&personal_list());
        let list = ListId::from_random_bytes(LIST);
        assert!(!r.holds_v2_fields(list));
        let mut v = view("Work");
        v.dates = 9;
        v.extensions
            .insert("example.app/icon".into(), vec![0x61, b'x']);
        r.apply(&set(10, 1, Some(v.clone())));
        r.apply(&set(11, 2, Some(view("Gone"))));
        r.apply(&set(12, 2, None));
        assert!(r.holds_v2_fields(list));
        let ops = r.to_ops();
        assert!(ops.iter().any(|o| !o.fits_v1()));
        let mut again = Replica::new();
        for o in &ops {
            let back = Op::decode(list, &o.encode_v2(None)).unwrap();
            again.apply(&back);
        }
        assert_eq!(again, r);
        assert_eq!(again.personal().views().get(&id(1)), Some(&v));
    }

    #[test]
    fn a_view_in_a_list_that_isnt_my_personal_list_is_never_mine() {
        let mut r = Replica::new();
        r.apply(&Op {
            kind: OpKind::CreateList {
                fields: vec![ListField::Name("Home".into())],
            },
            ..op(1, vec![])
        });
        r.apply(&set(10, 1, Some(view("Work"))));
        assert!(r.personal().views().is_empty());
    }
}
