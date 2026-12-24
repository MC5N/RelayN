use crate::model::ActivityEvent;
use std::collections::VecDeque;

pub struct EventBuffer {
    max: usize,
    events: VecDeque<ActivityEvent>,
}

impl EventBuffer {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            events: VecDeque::new(),
        }
    }
    pub fn push(&mut self, event: ActivityEvent) {
        self.events.push_front(event);
        while self.events.len() > self.max {
            self.events.pop_back();
        }
    }
    pub fn snapshot(&self) -> Vec<ActivityEvent> {
        self.events.iter().cloned().collect()
    }
}
