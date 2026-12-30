use super::{view::Snapshot, Settings};
use serde_json::{json, Value};
pub const VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const TOOLS: [(&str, &str); 5] = [
    (
        "get_service_status",
        "Read service version and snapshot health",
    ),
    (
        "list_tunnels",
        "Read authorized tunnel configuration and observed status",
    ),
    ("get_tunnel_status", "Read one authorized tunnel by ID"),
    (
        "list_network_interfaces",
        "Read authorized interface observations",
    ),
    (
        "get_debug_endpoints",
        "Read configured access endpoints and verification state",
    ),
];
pub fn dispatch(
    body: &[u8],
    settings: &Settings,
    snapshot: &Snapshot,
) -> Result<Option<String>, u16> {
    let msg: Value = serde_json::from_slice(body).map_err(|_| 400u16)?;
    if msg["jsonrpc"] != "2.0" {
        return Err(400);
    }
    let method = msg["method"].as_str().ok_or(400u16)?;
    if msg.get("id").is_none() && method.starts_with("notifications/") {
        return Ok(None);
    }
    let id = &msg["id"];
    if !id.is_string() && !id.is_i64() && !id.is_u64() {
        return Err(400);
    }
    let params = &msg["params"];
    let error = |code: i32, message: &str| {
        Ok(Some(
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}).to_string(),
        ))
    };
    let result = match method {
        "initialize" => {
            let version = params["protocolVersion"]
                .as_str()
                .filter(|v| VERSIONS.contains(v))
                .unwrap_or(VERSIONS[0]);
            json!({"protocolVersion":version,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"PortWeave","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools":TOOLS.iter().map(|(name,description)|{
        let schema=if *name=="get_tunnel_status"{json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false})}else{json!({"type":"object","properties":{},"additionalProperties":false})};
        json!({"name":name,"description":description,"inputSchema":schema,"annotations":{"readOnlyHint":true,"openWorldHint":false}})
    }).collect::<Vec<_>>()}),
        "tools/call" => {
            let Some(name) = params["name"]
                .as_str()
                .filter(|n| TOOLS.iter().any(|(t, _)| t == n))
            else {
                return error(-32602, "Unknown tool");
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let expected = usize::from(name == "get_tunnel_status");
            if args.as_object().is_none_or(|m| m.len() != expected)
                || expected == 1 && !args["id"].is_string()
            {
                return error(-32602, "Invalid arguments");
            }
            let Some(result) = snapshot.query(name, args["id"].as_str(), settings) else {
                return error(-32602, "Resource unavailable");
            };
            json!({"content":[{"type":"text","text":result.to_string()}],"structuredContent":result,"isError":false})
        }
        _ => return error(-32601, "Method not found"),
    };
    Ok(Some(
        json!({"jsonrpc":"2.0","id":id,"result":result}).to_string(),
    ))
}
