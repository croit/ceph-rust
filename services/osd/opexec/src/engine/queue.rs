// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! An indexed AVL sequence with stable arena handles and linked iteration.
//! Lookup by position, rank of a handle, insertion and removal are O(log n).
//! Removing an entry never moves another entry. Vacant arena slots are reused.

use std::ops::Index;

struct Node<T> {
    value: Option<T>,
    parent: Option<usize>,
    child: [Option<usize>; 2],
    prev: Option<usize>,
    next: Option<usize>,
    height: i32,
    len: usize,
    weight: usize,
    sum: usize,
}

pub(super) struct Queue<T> {
    nodes: Vec<Node<T>>,
    free: Option<usize>,
    root: Option<usize>,
    first: Option<usize>,
    last: Option<usize>,
    #[cfg(test)]
    pub steps: std::cell::Cell<usize>,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            free: None,
            root: None,
            first: None,
            last: None,
            #[cfg(test)]
            steps: std::cell::Cell::new(0),
        }
    }
}

impl<T> Queue<T> {
    fn node(&self, id: usize) -> &Node<T> {
        #[cfg(test)]
        self.steps.set(self.steps.get() + 1);
        &self.nodes[id]
    }
    fn node_mut(&mut self, id: usize) -> &mut Node<T> {
        #[cfg(test)]
        self.steps.set(self.steps.get() + 1);
        &mut self.nodes[id]
    }
    fn size(&self, id: Option<usize>) -> usize {
        id.map_or(0, |i| self.node(i).len)
    }
    fn height(&self, id: Option<usize>) -> i32 {
        id.map_or(0, |i| self.node(i).height)
    }
    fn sum(&self, id: Option<usize>) -> usize {
        id.map_or(0, |i| self.node(i).sum)
    }
    pub fn len(&self) -> usize {
        self.size(self.root)
    }
    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }
    fn update(&mut self, id: usize) {
        let [l, r] = self.node(id).child;
        let (len, height, sum) = (
            1 + self.size(l) + self.size(r),
            1 + self.height(l).max(self.height(r)),
            self.node(id).weight + self.sum(l) + self.sum(r),
        );
        let n = self.node_mut(id);
        n.len = len;
        n.height = height;
        n.sum = sum;
    }
    fn replace_child(&mut self, parent: Option<usize>, old: usize, new: Option<usize>) {
        if let Some(p) = parent {
            let side = usize::from(self.node(p).child[1] == Some(old));
            debug_assert_eq!(self.node(p).child[side], Some(old));
            self.node_mut(p).child[side] = new;
        } else {
            debug_assert_eq!(self.root, Some(old));
            self.root = new;
        }
        if let Some(n) = new {
            self.node_mut(n).parent = parent;
        }
    }
    /// Rotate a subtree without changing the edge from its old parent.
    fn rotate_subtree(&mut self, id: usize, side: usize) -> usize {
        let top = self.node(id).child[side].expect("rotation child");
        let mid = self.node(top).child[1 - side];
        let parent = self.node(id).parent;
        self.node_mut(id).child[side] = mid;
        if let Some(m) = mid {
            self.node_mut(m).parent = Some(id);
        }
        self.node_mut(top).parent = parent;
        self.node_mut(top).child[1 - side] = Some(id);
        self.node_mut(id).parent = Some(top);
        self.update(id);
        self.update(top);
        top
    }
    /// Lift the child on `side` (0 = right rotation, 1 = left rotation).
    fn rotate(&mut self, id: usize, side: usize) -> usize {
        let parent = self.node(id).parent;
        let top = self.rotate_subtree(id, side);
        self.replace_child(parent, id, Some(top));
        top
    }
    /// Join ordered AVL subtrees around a detached pivot, retaining all handles.
    fn join(&mut self, left: Option<usize>, pivot: usize, right: Option<usize>) -> usize {
        let delta = self.height(left) - self.height(right);
        if delta.abs() <= 1 {
            self.node_mut(pivot).child = [left, right];
            for child in [left, right].into_iter().flatten() {
                self.node_mut(child).parent = Some(pivot);
            }
            self.update(pivot);
            return pivot;
        }
        let side = usize::from(delta > 0);
        let root = if side == 1 {
            left.unwrap()
        } else {
            right.unwrap()
        };
        let inner = self.node(root).child[side];
        let child = if side == 1 {
            self.join(inner, pivot, right)
        } else {
            self.join(left, pivot, inner)
        };
        self.node_mut(root).child[side] = Some(child);
        self.node_mut(child).parent = Some(root);
        self.update(root);
        let [l, r] = self.node(root).child;
        let delta = self.height(l) - self.height(r);
        if delta.abs() <= 1 {
            return root;
        }
        let side = usize::from(delta < 0);
        let child = self.node(root).child[side].unwrap();
        if self.height(self.node(child).child[1 - side]) > self.height(self.node(child).child[side])
        {
            let top = self.rotate_subtree(child, 1 - side);
            self.node_mut(root).child[side] = Some(top);
            self.node_mut(top).parent = Some(root);
        }
        self.rotate_subtree(root, side)
    }
    fn build(&mut self, ids: &[usize], parent: Option<usize>) -> Option<usize> {
        if ids.is_empty() {
            return None;
        }
        let mid = ids.len() / 2;
        let root = ids[mid];
        let left = self.build(&ids[..mid], Some(root));
        let right = self.build(&ids[mid + 1..], Some(root));
        let n = self.node_mut(root);
        n.parent = parent;
        n.child = [left, right];
        self.update(root);
        Some(root)
    }
    /// Append a batch in O(batch + log(len)), returning handles in input order.
    pub fn extend_weighted(&mut self, values: impl IntoIterator<Item = (T, usize)>) -> Vec<usize> {
        let values = values.into_iter();
        let mut ids = Vec::with_capacity(values.size_hint().0);
        for (value, weight) in values {
            let node = Node {
                value: Some(value),
                parent: None,
                child: [None; 2],
                prev: self.last,
                next: None,
                height: 1,
                len: 1,
                weight,
                sum: weight,
            };
            let id = if let Some(id) = self.free {
                self.free = self.nodes[id].next;
                self.nodes[id] = node;
                id
            } else {
                self.nodes.push(node);
                self.nodes.len() - 1
            };
            if let Some(last) = self.last {
                self.node_mut(last).next = Some(id);
            } else {
                self.first = Some(id);
            }
            self.last = Some(id);
            ids.push(id);
        }
        if let Some((&pivot, rest)) = ids.split_first() {
            let right = self.build(rest, None);
            let root = self.join(self.root, pivot, right);
            self.node_mut(root).parent = None;
            self.root = Some(root);
        }
        ids
    }
    fn balance(&mut self, mut at: Option<usize>) {
        while let Some(mut id) = at {
            self.update(id);
            let [l, r] = self.node(id).child;
            let delta = self.height(l) - self.height(r);
            if delta.abs() > 1 {
                let side = usize::from(delta < 0);
                let c = self.node(id).child[side].unwrap();
                if self.height(self.node(c).child[1 - side]) > self.height(self.node(c).child[side])
                {
                    self.rotate(c, 1 - side);
                }
                id = self.rotate(id, side);
            }
            at = self.node(id).parent;
        }
    }
    pub fn handle(&self, mut pos: usize) -> Option<usize> {
        let mut at = self.root;
        while let Some(id) = at {
            let left = self.size(self.node(id).child[0]);
            if pos == left {
                return Some(id);
            }
            let side = usize::from(pos > left);
            if side == 1 {
                pos -= left + 1;
            }
            at = self.node(id).child[side];
        }
        None
    }
    pub fn rank(&self, mut id: usize) -> usize {
        let mut rank = self.size(self.node(id).child[0]);
        while let Some(p) = self.node(id).parent {
            if self.node(p).child[1] == Some(id) {
                rank += 1 + self.size(self.node(p).child[0]);
            }
            id = p;
        }
        rank
    }
    pub fn get(&self, pos: usize) -> Option<&T> {
        self.handle(pos)
            .map(|id| self.node(id).value.as_ref().unwrap())
    }
    /// Access a live handle obtained from insertion without resolving its rank.
    pub fn get_handle_mut(&mut self, id: usize) -> &mut T {
        self.node_mut(id).value.as_mut().expect("live queue handle")
    }
    pub fn front(&self) -> Option<&T> {
        self.first.map(|id| self.node(id).value.as_ref().unwrap())
    }
    pub fn insert(&mut self, pos: usize, value: T) -> usize {
        self.insert_weighted(pos, value, 0)
    }
    pub fn insert_weighted(&mut self, mut pos: usize, value: T, weight: usize) -> usize {
        assert!(pos <= self.len());
        let next = self.handle(pos);
        let prev = next.map_or(self.last, |id| self.node(id).prev);
        let (mut at, mut parent, mut side) = (self.root, None, 0);
        while let Some(id) = at {
            parent = Some(id);
            let left = self.size(self.node(id).child[0]);
            side = usize::from(pos > left);
            if side == 1 {
                pos -= left + 1;
            }
            at = self.node(id).child[side];
        }
        let node = Node {
            value: Some(value),
            parent,
            child: [None; 2],
            prev,
            next,
            height: 1,
            len: 1,
            weight,
            sum: weight,
        };
        let id = if let Some(id) = self.free {
            self.free = self.nodes[id].next;
            self.nodes[id] = node;
            id
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        };
        if let Some(p) = parent {
            self.node_mut(p).child[side] = Some(id);
        } else {
            self.root = Some(id);
        }
        if let Some(p) = prev {
            self.node_mut(p).next = Some(id);
        } else {
            self.first = Some(id);
        }
        if let Some(n) = next {
            self.node_mut(n).prev = Some(id);
        } else {
            self.last = Some(id);
        }
        self.balance(parent);
        id
    }
    pub fn remove(&mut self, pos: usize) -> Option<T> {
        let id = self.handle(pos)?;
        Some(self.remove_handle(id))
    }
    pub fn remove_handle(&mut self, id: usize) -> T {
        let (parent, [l, r], prev, next) = {
            let n = self.node(id);
            (n.parent, n.child, n.prev, n.next)
        };
        if let Some(p) = prev {
            self.node_mut(p).next = next;
        } else {
            self.first = next;
        }
        if let Some(n) = next {
            self.node_mut(n).prev = prev;
        } else {
            self.last = prev;
        }
        let start = if let (Some(l), Some(r)) = (l, r) {
            let mut successor = r;
            while let Some(left) = self.node(successor).child[0] {
                successor = left;
            }
            let sp = self.node(successor).parent.unwrap();
            let start = if sp == id {
                Some(successor)
            } else {
                let sr = self.node(successor).child[1];
                self.replace_child(Some(sp), successor, sr);
                self.node_mut(successor).child[1] = Some(r);
                self.node_mut(r).parent = Some(successor);
                Some(sp)
            };
            self.replace_child(parent, id, Some(successor));
            self.node_mut(successor).child[0] = Some(l);
            self.node_mut(l).parent = Some(successor);
            start
        } else {
            self.replace_child(parent, id, l.or(r));
            parent
        };
        let value = self.nodes[id].value.take().unwrap();
        self.nodes[id].next = self.free;
        self.free = Some(id);
        self.balance(start);
        value
    }
    /// Sum of weights strictly before `pos`.
    pub fn prefix_weight(&self, mut pos: usize) -> usize {
        let (mut at, mut sum) = (self.root, 0);
        while let Some(id) = at {
            let n = self.node(id);
            let left = self.size(n.child[0]);
            if pos <= left {
                at = n.child[0];
            } else {
                sum += self.sum(n.child[0]) + n.weight;
                pos -= left + 1;
                at = n.child[1];
            }
        }
        sum
    }
    /// First position whose value does not satisfy a monotone predicate.
    pub fn partition_point(&self, mut before: impl FnMut(&T) -> bool) -> usize {
        let (mut at, mut pos) = (self.root, 0);
        while let Some(id) = at {
            let n = self.node(id);
            if before(n.value.as_ref().unwrap()) {
                pos += 1 + self.size(n.child[0]);
                at = n.child[1];
            } else {
                at = n.child[0];
            }
        }
        pos
    }
    pub fn iter(&self) -> Iter<'_, T> {
        Iter {
            queue: self,
            next: self.first,
        }
    }
    pub fn iter_from(&self, pos: usize) -> Iter<'_, T> {
        Iter {
            queue: self,
            next: self.handle(pos),
        }
    }
    pub fn into_deque<U>(mut self, mut map: impl FnMut(T) -> U) -> std::collections::VecDeque<U> {
        let mut values = std::collections::VecDeque::with_capacity(self.len());
        let mut next = self.first;
        while let Some(id) = next {
            let n = &mut self.nodes[id];
            next = n.next;
            values.push_back(map(n.value.take().unwrap()));
        }
        values
    }
}
impl<T> Index<usize> for Queue<T> {
    type Output = T;
    fn index(&self, pos: usize) -> &T {
        self.get(pos).expect("queue position")
    }
}
pub(super) struct Iter<'a, T> {
    queue: &'a Queue<T>,
    next: Option<usize>,
}
impl<'a, T> Iterator for Iter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<Self::Item> {
        let node = self.queue.node(self.next?);
        self.next = node.next;
        Some(node.value.as_ref().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(q: &Queue<usize>, id: Option<usize>, parent: Option<usize>) -> (usize, i32, usize) {
        let Some(id) = id else { return (0, 0, 0) };
        let n = q.node(id);
        assert_eq!(n.parent, parent);
        let (ls, lh, lw) = verify(q, n.child[0], Some(id));
        let (rs, rh, rw) = verify(q, n.child[1], Some(id));
        assert!((lh - rh).abs() <= 1);
        assert_eq!(
            (n.len, n.height, n.sum),
            (1 + ls + rs, 1 + lh.max(rh), lw + rw + n.weight)
        );
        (n.len, n.height, n.sum)
    }

    #[test]
    fn append_batches_preserve_handles_balance_and_linear_work() {
        for n in [0usize, 1, 31, 1024, 16384] {
            for count in [0usize, 1, 2, 127, 128, 255] {
                let mut q = Queue::default();
                let mut handles: Vec<_> = (0..n).map(|v| q.insert_weighted(v, v, v % 2)).collect();
                q.steps.set(0);
                handles.extend(q.extend_weighted((n..n + count).map(|v| (v, v % 2))));
                let steps = q.steps.get();
                let log = usize::BITS - (n + count + 1).leading_zeros();
                assert!(
                    steps <= 100 * count + 160 * log as usize,
                    "n={n} count={count}: {steps}"
                );
                assert_eq!(
                    q.iter().copied().collect::<Vec<_>>(),
                    (0..n + count).collect::<Vec<_>>()
                );
                for (pos, &handle) in handles.iter().enumerate() {
                    assert_eq!(q.rank(handle), pos);
                    assert_eq!(q.prefix_weight(pos), pos / 2);
                }
                verify(&q, q.root, None);
                if !handles.is_empty() {
                    let pos = handles.len() / 2;
                    assert_eq!(q.remove_handle(handles[pos]), pos);
                    verify(&q, q.root, None);
                }
            }
        }
    }

    #[test]
    fn stable_handles_order_and_weights_match_a_vector_under_edits() {
        let mut rng = 17u64;
        let mut random = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng as usize
        };
        let mut q = Queue::default();
        let mut model = Vec::new();
        let mut peak = 0;
        for value in 0..5000 {
            if model.len() < 100 && random() % 5 == 0 {
                let count = random() % 17;
                let values: Vec<_> = (0..count)
                    .map(|i| (value * 32 + i, (value * 32 + i) % 2))
                    .collect();
                let ids = q.extend_weighted(values.iter().copied());
                model.extend(
                    values
                        .into_iter()
                        .zip(ids)
                        .map(|((value, _), id)| (value, id)),
                );
                peak = peak.max(model.len());
            }
            if model.is_empty() || (model.len() < 100 && random() % 2 == 0) {
                let pos = random() % (model.len() + 1);
                let id = q.insert_weighted(pos, value, value % 2);
                model.insert(pos, (value, id));
                peak = peak.max(model.len());
            } else {
                let pos = random() % model.len();
                let (value, id) = model.remove(pos);
                assert_eq!(q.remove_handle(id), value);
            }
            assert_eq!(
                q.iter().copied().collect::<Vec<_>>(),
                model.iter().map(|x| x.0).collect::<Vec<_>>()
            );
            for (pos, &(value, id)) in model.iter().enumerate() {
                assert_eq!(q.rank(id), pos);
                assert_eq!(q[pos], value);
                assert_eq!(
                    q.prefix_weight(pos),
                    model[..pos].iter().map(|x| x.0 % 2).sum::<usize>()
                );
            }
            verify(&q, q.root, None);
            assert_eq!(q.nodes.len(), peak, "vacancies must be reused");
        }
        let want: Vec<_> = model.into_iter().map(|x| x.0).collect();
        assert_eq!(
            q.into_deque(std::convert::identity)
                .into_iter()
                .collect::<Vec<_>>(),
            want
        );
    }
}
