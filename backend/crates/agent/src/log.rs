//! Where an op's progress lines go: the socket (as `Frame::Log`) or nowhere.
use tokio::sync::mpsc::UnboundedSender;

#[derive(Clone, Default)]
pub struct Log {
    tx: Option<UnboundedSender<String>>,
}

impl Log {
    pub fn new(tx: UnboundedSender<String>) -> Log {
        Log { tx: Some(tx) }
    }
    pub fn none() -> Log {
        Log { tx: None }
    }
    pub fn line(&self, l: impl Into<String>) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(l.into());
        }
    }
}
