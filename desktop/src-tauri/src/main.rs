#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[tauri::command]
async fn manage(words: Vec<String>) -> Result<String, String> {
    if words.is_empty()
        || words
            .iter()
            .any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err("参数无效".into());
    }
    match words[0].as_str() {
        "service" | "events" | "snapshot" | "mcp" | "group" | "mode" | "priority" | "label"
        | "associate" | "unbind" | "wifi" | "interfaces" | "set" | "disable" | "enable"
        | "remove" | "ssh" => (),
        _ => return Err("操作不受支持".into()),
    }
    tauri::async_runtime::spawn_blocking(move || {
        if words[0] == "service" && words.len() == 2 {
            return portweave::ipc::maintenance(&words[1]).map_err(|e| e.to_string());
        }
        portweave::ipc::exchange(words.join(" ").as_bytes()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "后台请求中断".to_string())?
}
#[tauri::command]
async fn import_key() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| portweave::import::choose().map_err(|e| e.to_string()))
        .await
        .map_err(|_| "本机导入中断".to_string())?
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![manage, import_key])
        .run(tauri::generate_context!())
        .expect("PortWeave desktop");
}
