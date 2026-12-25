//! Notifications of new mail in this browser. The browser parts are in the
//! web client; this only talks to the server.

use onyx_proto::{PushDevice, PushKeyResponse, PushSubscribeRequest};

use crate::{Result, Session};

impl Session {
    /// The key to subscribe with; `None` if the server has no notifications.
    pub async fn push_key(&self) -> Result<Option<String>> {
        let r: PushKeyResponse = self.client.get("/push/key").await?;
        Ok(r.key)
    }

    pub async fn push_devices(&self) -> Result<Vec<PushDevice>> {
        self.client.get("/push/subscriptions").await
    }

    pub async fn push_subscribe(&self, req: &PushSubscribeRequest) -> Result<PushDevice> {
        self.client.post("/push/subscriptions", req).await
    }

    pub async fn push_unsubscribe(&self, id: &str) -> Result<()> {
        self.delete_path(&format!("/push/subscriptions/{id}")).await
    }
}
