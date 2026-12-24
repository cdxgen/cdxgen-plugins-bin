//! Collection lengths that Rust 1.101 made callable in const contexts. A
//! length is a count, so it carries none of the stored data.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, LinkedList, VecDeque};

use crate::{input, run};

static QUEUE: VecDeque<u8> = VecDeque::new();
static MAP: BTreeMap<u8, u8> = BTreeMap::new();
static SET: BTreeSet<u8> = BTreeSet::new();
static HEAP: BinaryHeap<u8> = BinaryHeap::new();
static LIST: LinkedList<u8> = LinkedList::new();

const fn total_len() -> usize {
    QUEUE.len() + MAP.len() + SET.len() + HEAP.len() + LIST.len()
}

const fn all_empty() -> bool {
    QUEUE.is_empty() && MAP.is_empty() && SET.is_empty() && HEAP.is_empty() && LIST.is_empty()
}

const SLOTS: usize = total_len() + 1;

fn clean_queue_length() {
    let mut queue = VecDeque::new();
    queue.push_back(input());
    run(queue.len().to_string());
}

pub fn run_all() {
    let buffer = [0_u8; SLOTS];
    let _ = (buffer, all_empty());
    clean_queue_length();
}
