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
      listen,
      target: f.configured || "—",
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
    ? [verb, row.listen.split(":").at(-1)]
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
      f.managed !== "true"
    )
      throw Error("凭证数据不完整");
    return {
      id,
      algorithm,
      pin,
      alias: f.alias === "-" ? "" : f.alias,
      refs: f.profiles ? f.profiles.split(",") : [],
      available: pin.startsWith("SHA256:"),
    };
  });
}
