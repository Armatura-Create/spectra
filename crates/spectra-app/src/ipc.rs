//! IPC commands: the only way the UI acts. They take no URLs, keys or tokens and
//! return ready-to-show data (DESIGN §4).

use std::sync::Arc;

use tauri::State;

use crate::flow::{Flow, SentView};
use crate::model::Model;

type FlowState<'a> = State<'a, Arc<Flow>>;

#[tauri::command]
pub fn model(flow: FlowState<'_>) -> Model {
    flow.model()
}

#[tauri::command]
pub fn submit_link(flow: FlowState<'_>, link: String) {
    flow.submit_link(&link);
}

#[tauri::command]
pub fn consent(flow: FlowState<'_>, accept: bool) {
    flow.consent(accept);
}

#[tauri::command]
pub fn end_check(flow: FlowState<'_>) {
    flow.end_check();
}

#[tauri::command]
pub async fn send_chat(flow: FlowState<'_>, text: String) -> Result<(), String> {
    Arc::clone(&flow).send_chat(text).await
}

#[tauri::command]
pub fn sent_view(flow: FlowState<'_>) -> Option<SentView> {
    flow.sent_view()
}

#[tauri::command]
pub fn close(flow: FlowState<'_>) {
    flow.close();
}

#[tauri::command]
pub fn retry(flow: FlowState<'_>) {
    flow.retry();
}
