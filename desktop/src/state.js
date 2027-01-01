const attrs = (parts) =>
  Object.fromEntries(
    parts.filter((x) => x.includes("=")).map((x) => x.split("=")),
  );
const mappingLabels = {
  Match: "一致",
  Missing: "缺失",
  Unexpected: "意外残留",
  Different: "不一致",
  Unknown: "未知",
  Stale: "已过期",
};
export function parse(text, now = Date.now()) {
  const sections = { rules: [], ssh: [], profiles: [] };
  let section;
  for (const line of text.split("\n")) {
    if (Object.hasOwn(sections, line)) {
      section = line;
      continue;
    }
    if (!section) throw Error("状态帧格式错误");
    sections[section].push(line.split(" "));
  }
  if (section !== "profiles") throw Error("状态帧不完整");
  const profiles = sections.profiles.map(([name, host, port, user, pin]) => ({
    name,
    host,
    port,
    user,
    pin,
  }));
  const rows = sections.rules.map(([listen, ...parts]) => {
    const f = attrs(parts);
    const stale = f.sampled && now - Number(f.sampled) * 1000 > 4000;
    return {
      id: "tcp/" + listen,
      name: "",
      kind: "Windows",
      binding: readBinding(f.binding),
      group: f.group,
      chosen: f.selected,
      probe: f.probe === "true",
      reach: stale ? "已过期" : reachability(f.target_reachability),
      candidates: f.candidates?.split("|").map((text) => {
        const [id, target, binding, probe, priority, reason, health] =
          text.split(";");
        return {
          id,
          target,
          binding: readBinding(binding),
          probe: probe === "tcp",
          priority,
          reason: stale
            ? "已过期"
            : reason === "Eligible"
              ? "ok"
              : networkReason(reason),
          reach: stale ? "已过期" : reachability(health),
        };
      }),
      blocked:
        f.blocked && f.blocked !== "none" ? networkReason(f.blocked) : "",
      listen,
      target: f.configured === "none" ? "无活动候选" : f.configured || "—",
      left: "本机",
      right: "本机出口",
      enabled: f.enabled === "true",
      desired: f.desired,
      observed: f.observed,
      ready: stale ? "unknown" : f.listener_ready,
      match: stale ? "已过期" : mappingLabels[f.config_state] || "未知",
      sample: f.sampled,
      error: f.error === "None" ? "" : f.error,
      via: "Portproxy",
      detail: "TCP · 系统路由",
      revision: f.revision,
    };
  });
  for (const [
    name,
    flag,
    profile,
    kind,
    listen,
    target,
    ...parts
  ] of sections.ssh) {
    const f = attrs(parts),
      p = profiles.find((x) => x.name === profile),
      local = kind === "L";
    const remote = p?.host || profile;
    rows.push({
      id: "ssh/" + name,
      kind: "SSH-" + kind,
      profile,
      name,
      listen,
      target,
      enabled: flag === "on",
      desired: flag === "on" ? target : "none",
      observed: "unknown",
      match: "未知",
      ready: f.listener_ready,
      error: f.error || (parts[0] === "worker-exited" ? "工作进程退出" : ""),
      left: local ? "本机" : remote,
      right: local ? remote : "本机",
      via: "SSH · " + profile,
      detail: p ? remote + ":" + p.port : "连接配置缺失",
      client: f.client,
    });
  }
  return {
    profiles,
    rows: rows.map((item) => {
      const status = item.error
        ? "异常"
        : !item.enabled
          ? "已停用"
          : item.blocked
            ? "条件未满足"
            : item.ready === "true"
              ? "监听中"
              : item.ready === "false"
                ? "未监听"
                : "待确认";
      return {
        ...item,
        status,
        tone:
          { 异常: "red", 监听中: "green", 已停用: "gray" }[status] || "amber",
      };
    }),
  };
}
export function action(row, verb) {
  const tcp = row.kind === "Windows";
  return tcp
    ? [verb, entry(row.listen)]
    : [
        "ssh",
        { enable: "start", disable: "stop", remove: "remove" }[verb],
        row.name,
      ];
}
export function endpoint(value) {
  return value === "none"
    ? "无映射"
    : value === "unknown" || !value
      ? "未知"
      : value;
}

export function credentials(frame) {
  const [heading, ...lines] = frame.split("\n");
  if (heading !== "keys") throw Error("凭证列表不完整");
  return lines.map((line) => {
    const [prefix, id, algorithm, pin, ...parts] = line.split(" ");
    const f = attrs(parts);
    if (
      prefix !== "credential" ||
      !/^[a-f0-9]{32}$/.test(id) ||
      !pin ||
      f.profiles === undefined ||
      !(
        f.managed === "true" ||
        (f.managed === "false" && ["true", "false"].includes(f.unlocked))
      )
    )
      throw Error("凭证数据不完整");
    return {
      id,
      algorithm,
      pin,
      alias: f.alias === "-" ? "" : f.alias,
      refs: f.profiles ? f.profiles.split(",") : [],
      managed: f.managed === "true",
      available:
        pin.startsWith("SHA256:") &&
        (f.managed === "true" || f.unlocked === "true"),
    };
  });
}

export const encode = (text) =>
  Array.from(new TextEncoder().encode(text), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
export function decode(hex) {
  if (!hex || hex === "-") return "";
  if (!/^(?:[a-f0-9]{2})+$/i.test(hex)) throw Error("编码错误");
  return new TextDecoder().decode(
    Uint8Array.from(hex.match(/../g), (x) => parseInt(x, 16)),
  );
}
export function inventory(text) {
  const [header, ...lines] = text.split("\n");
  if (!header.startsWith("interfaces ")) throw Error("无网卡快照");
  const policy = attrs(header.split(" "));
  return {
    wifi: policy.wifi === "true",
    time: Number(policy.sampled) || 0,
    items: lines.map((line) => {
      const [id, ...parts] = line.split(" ");
      const f = attrs(parts);
      return {
        ...f,
        id,
        systemName: decode(f.name),
        alias: decode(f.alias),
        purpose: decode(f.purpose),
        name: [decode(f.alias), decode(f.name)].filter(Boolean).join(" · "),
        description: decode(f.description),
        ssid: decode(f.ssid),
        wifi: f.type === "wifi",
      };
    }),
  };
}
export function readBinding(text) {
  if (!text || text === "-") return null;
  const [id, type, cidr, mode, ssid] = text.split(",");
  return {
    id,
    wifi: type === "wifi",
    cidr: cidr === "-" ? "" : cidr,
    same: mode === "same",
    ssid: decode(ssid),
    raw: ssid,
  };
}
export function networkReason(reason) {
  return (
    {
      NoCandidate: "无可用候选",
      ProbeFailed: "探测连续失败",
      PolicyDisabled: "Wi-Fi 策略关闭",
      Missing: "网卡不存在",
      KindChanged: "网卡类型变化",
      Disabled: "网卡禁用",
      Disconnected: "链路断开",
      WifiDisconnected: "热点未连接",
      SsidUnknown: "热点信息未知",
      SsidMismatch: "热点不匹配",
      AddressMissing: "缺少有效 IP",
      LocalNetworkMismatch: "本机地址不匹配",
      SubnetMismatch: "目标不在同一子网",
      RouteUnknown: "出口未知",
      WrongRoute: "出口不匹配",
      ObservationUnavailable: "网卡快照失效",
    }[reason] || reason
  );
}

export function reachability(value) {
  return (
    {
      reachable: "可达",
      unreachable: "连接失败",
      timeout: "超时",
      not_checked: "未探测",
      stale: "已过期",
      unknown: "未知",
    }[value] || "未探测"
  );
}

export function entry(value) {
  return value?.replace(/^127\.0\.0\.1:/, "") || "";
}
export function socket(value) {
  return value.includes(":") ? value : "127.0.0.1:" + value;
}
