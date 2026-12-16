//! Per-user change notifications (feeds the SSE `/events` stream and IMAP IDLE in the bridge).

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::sync::broadcast;

#[derive(Default)]
pub struct Events {
    channels: Mutex<HashMap<i64, broadcast::Sender<i64>>>,
}

impl Events {
    pub fn subscribe(&self, user_id: i64) -> broadcast::Receiver<i64> {
        let mut map = self.channels.lock().unwrap();
        map.entry(user_id)
            .or_insert_with(|| broadcast::channel(16).0)
            .subscribe()
    }

    pub fn notify(&self, user_id: i64, modseq: i64) {
        let mut map = self.channels.lock().unwrap();
        if let Some(tx) = map.get(&user_id)
            && tx.send(modseq).is_err()
        {
            map.remove(&user_id);
        }
    }
}
