<script>
  import Adapter from "./Adapter.svelte";
  import ArrowDown from "@lucide/svelte/icons/arrow-down";
  import ArrowUp from "@lucide/svelte/icons/arrow-up";
  import ArrowUpDown from "@lucide/svelte/icons/arrow-up-down";
  import ArrowRight from "@lucide/svelte/icons/arrow-right";
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import CornerDownRight from "@lucide/svelte/icons/corner-down-right";
  import Monitor from "@lucide/svelte/icons/monitor";
  import Server from "@lucide/svelte/icons/server";
  import Terminal from "@lucide/svelte/icons/terminal";
  import Plus from "@lucide/svelte/icons/plus";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleAlert from "@lucide/svelte/icons/circle-alert";
  import CirclePause from "@lucide/svelte/icons/circle-pause";
  import CircleX from "@lucide/svelte/icons/circle-x";
  import { entry, socket } from "./state.js";
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import Service from "./Service.svelte";
  import Mcp from "./Mcp.svelte";
  import Group from "./Group.svelte";
  import Interfaces from "./Interfaces.svelte";
  import { parse, action, endpoint, inventory, encode } from "./state.js";
  import logo from "./logo.svg";
  import Connections from "./Connections.svelte";
  import Topology from "./Topology.svelte";
  let rows = $state([]),
    profiles = $state([]),
    order = $state([]),
    selected = $state(""),
    term = $state(""),
    filter = $state("全部"),
    failure = $state(""),
    message = $state(""),
    connected = $state(false),
    last = $state("");
  let pending = $state(false),
    loading = false,
    compact = $state(false),
    editor = $state(),
    editing = $state(false),
    kind = $state("Windows"),
    listen = $state(""),
    probe = $state(false),
    target = $state(""),
    name = $state(""),
    profile = $state(""),
    formError = $state("");
  const emptyNetwork = { wifi: false, time: 0, items: [] };
  let network = $state(emptyNetwork),
    adapter = $state(""),
    cidr = $state(""),
    ssid = $state(""),
    same = $state(true),
    original = $state(null);
  let options = $derived(
    network.items.filter((item) => !item.wifi || network.wifi),
  );
  let nic = $derived(options.find((item) => item.id === adapter));
  let expanded = $state([]);
  let sortField = $state(""),
    ascending = $state(true);
  const send = (...words) => invoke("manage", { words });
  const stamp = () => new Date().toLocaleTimeString("zh-CN", { hour12: false });
  const kinds = ["Windows", "SSH-L", "SSH-R"];
  let visible = $derived(
    order
      .map((id) => rows.find((r) => r.id === id))
      .filter(
        (r) =>
          r &&
          (filter === "全部" || filter === r.kind) &&
          [
            r.listen,
            r.target,
            r.name,
            r.left,
            r.right,
            r.status,
            r.via,
            r.blocked,
            r.nicName,
            r.purpose,
          ]
            .join(" ")
            .toLowerCase()
            .includes(term.toLowerCase()),
      ),
  );
  let current = $derived(visible.find((r) => r.id === selected) || visible[0]);
  let pr = $derived(profiles.find((p) => p.name === profile));
  let preview = $derived({
    kind,
    listen: kind === "Windows" ? socket(listen) : listen,
    target,
    left: kind === "SSH-R" ? pr?.host || "远程" : "本机",
    right: kind === "SSH-L" ? pr?.host || "远程" : "本机",
    via: kind === "Windows" ? "Portproxy" : kind,
    detail:
      kind === "Windows"
        ? nic?.name || "TCP · 系统路由"
        : pr
          ? pr.host + ":" + pr.port
          : "请选择连接",
  });
  async function refresh() {
    if (loading || pending) return;
    loading = true;
    try {
      const snap = parse(await send("snapshot"));
      try {
        network = inventory(await send("interfaces"));
      } catch {
        network = emptyNetwork;
      }
      rows = snap.rows.map((r) => {
        if (r.group) {
          const candidates = r.candidates.map((c) => ({
            ...c,
            nic:
              network.items.find((n) => n.id === c.binding.id)?.name ||
              "网卡不可用",
            active:
              c.id === r.chosen &&
              r.match === "一致" &&
              r.ready === "true" &&
              !r.error &&
              r.observed === c.target,
          }));
          const active = candidates.find((c) => c.active);
          return {
            ...r,
            candidates,
            name: active?.id || "",
            right: active?.nic || "共享入口",
            nicName: candidates
              .map((c) => [c.id, c.nic, c.target].join(" "))
              .join(" "),
            via: "互斥组",
            detail: active?.nic || "未确认生效",
          };
        }
        if (!r.binding) return r;
        const nicName =
          network.items.find((n) => n.id === r.binding.id)?.name ||
          "网卡不可用";
        return {
          ...r,
          nicName,
          purpose: network.items.find((n) => n.id === r.binding.id)?.purpose,
          detail: nicName + " · 系统路由",
        };
      });
      profiles = snap.profiles;
      const ids = new Set(rows.map((r) => r.id));
      order = order
        .filter((id) => ids.has(id))
        .concat(rows.map((r) => r.id).filter((id) => !order.includes(id)));
      last = stamp();
      connected = true;
      failure = "";
    } catch (e) {
      failure = String(e);
      connected = false;
      network = emptyNetwork;
      rows = [];
      profiles = [];
      order = [];
    } finally {
      loading = false;
    }
  }
  onMount(() => {
    refresh();
    const timer = setInterval(refresh, 1000);
    return () => clearInterval(timer);
  });
  function sort(field) {
    ascending = sortField === field ? !ascending : true;
    sortField = field;
    const by = (r) =>
      field === "host"
        ? [r.left, r.right].join(" ")
        : field === "listenPort"
          ? r.listen.split(":").at(-1)
          : field === "targetPort"
            ? r.target.split(":").at(-1)
            : r[field];
    order = [...rows]
      .sort(
        (a, b) =>
          String(by(a)).localeCompare(String(by(b)), "zh", {
            numeric: true,
          }) * (ascending ? 1 : -1),
      )
      .map((r) => r.id);
  }
  async function run(words) {
    if (pending) return false;
    pending = true;
    message = "";
    try {
      await send(...words);
      message = "已提交 · 请核对实际状态";
      return true;
    } catch (e) {
      message = String(e);
      formError = message;
      return false;
    } finally {
      pending = false;
      await refresh();
    }
  }
  function edit(row) {
    original = row?.binding || null;
    adapter = original?.id || "";
    cidr = original?.cidr || "";
    same = original?.same ?? true;
    ssid = original?.ssid || "";
    editing = !!row;
    kind = row?.kind || "Windows";
    name = row?.name || "";
    profile = row?.profile || profiles[0]?.name || "";
    listen = kind === "Windows" ? entry(row?.listen) : row.listen;
    probe = !!row?.probe;
    target = row?.target || "";
    formError = "";
    editor.showModal();
  }
  async function save() {
    if (kind !== "Windows" && !profile) {
      formError = "请先在 SSH 管理中创建连接配置";
      return;
    }
    if (
      kind === "Windows" &&
      !editing &&
      rows.some((r) => r.listen === socket(listen) && r.kind === "Windows")
    ) {
      formError = "该入口已存在，请选择已有规则编辑";
      return;
    }
    if (kind === "Windows" && adapter && !nic) {
      formError = "该网卡当前不可绑定，请检查网络或 Wi-Fi 策略";
      return;
    }
    const ssidBytes =
      original && original.id === adapter && original.ssid === ssid
        ? original.raw
        : encode(ssid);
    if (kind === "Windows" && nic?.wifi && ssidBytes.length > 64) {
      formError = "SSID 不能超过 32 字节";
      return;
    }
    const binding = [
      adapter,
      nic?.wifi ? "wifi" : "wired",
      cidr || "-",
      same ? "same" : "routed",
      nic?.wifi && ssidBytes ? ssidBytes : "-",
    ].join(",");
    const words =
      kind === "Windows"
        ? adapter
          ? ["associate", listen, target, binding]
          : ["set", listen, target]
        : [
            "ssh",
            editing ? "edit" : "add",
            name,
            profile,
            kind.slice(-1),
            listen,
            target,
          ];
    if (kind === "Windows" && probe) words.push("probe=tcp");
    if (await run(words)) {
      selected = kind === "Windows" ? "tcp/" + socket(listen) : "ssh/" + name;
      editor.close();
    }
  }
</script>

<header>
  <img src={logo} alt="" /><strong>PortWeave</strong><i></i><span>
    转发管理
  </span>
  <div class="spacer"></div>
  <Service {send} {refresh} />
  <Mcp {rows} {network} {send} disabled={!connected || pending} />
  <span class={["signal", { online: connected }]}>
    {#if connected}<CircleCheck size={15} />{:else}<CircleAlert
        size={15}
      />{/if}
    {connected ? "服务在线" : "服务未连接"}
  </span><small>{last ? "更新于 " + last : "等待快照"}</small>
</header>
<main>
  <section class="headline">
    <h1>转发规则</h1>
    <div class="stats">
      <b>{rows.length}</b> 条规则
      <b class="online">{rows.filter((r) => r.status === "监听中").length}</b>
      监听中 <b class="danger">{rows.filter((r) => r.error).length}</b> 异常
    </div>
    <div class="spacer"></div>
    <Group {network} {run} {rows} disabled={!connected || pending} />
    <Interfaces {network} {run} disabled={!connected || pending} />
    <Connections {profiles} {send} {refresh} disabled={!connected || pending} />
    <button
      class="primary"
      disabled={!connected || pending}
      onclick={() => edit(null)}
    >
      <Plus size={16} /> 新建规则
    </button>
  </section>
  <section class="card listing">
    <div class="tools">
      {#each ["全部", ...kinds] as k}<button
          class={{ chosen: filter === k }}
          onclick={() => (filter = k)}
        >
          {k}
        </button>{/each}
      <div class="spacer"></div>
      <select
        aria-label="快速排序"
        value=""
        onchange={(e) => {
          sort(e.currentTarget.value);
          e.currentTarget.value = "";
        }}
      >
        <option value="" disabled>
          排序{["host", "listenPort", "targetPort"].includes(sortField)
            ? ascending
              ? " 升序"
              : " 降序"
            : ""}
        </option>
        <option value="host">主机</option><option value="listenPort">
          监听端口
        </option><option value="targetPort">目标端口</option>
      </select>
      <input
        type="search"
        placeholder="搜索主机、IP、端口或名称"
        aria-label="搜索"
        bind:value={term}
      />
      <button onclick={() => (compact = !compact)}>
        {compact ? "标准行高" : "紧凑行高"}
      </button>
    </div>
    <div class="scroll">
      <table class={{ compact }}>
        <thead>
          <tr>
            {#each [["listen", "监听入口"], ["target", "目标地址"], ["kind", "类型"], ["match", "配置核对"], ["status", "监听状态"], ["name", "名称"]] as col}
              <th>
                <button onclick={() => sort(col[0])}>
                  {col[1]}
                  {#if sortField !== col[0]}<ArrowUpDown
                      size={13}
                    />{:else if ascending}<ArrowUp size={13} />{:else}<ArrowDown
                      size={13}
                    />{/if}
                </button>
              </th>
            {/each}
            <th>拓扑</th>
          </tr>
        </thead>
        <tbody>
          {#each visible as row (row.id)}
            <tr
              class={{ selected: current?.id === row.id }}
              onclick={() => (selected = row.id)}
            >
              <td>
                <button class="address" onclick={() => (selected = row.id)}>
                  {row.listen}
                </button><small>{row.left}</small>
              </td>
              <td>
                <b class="mono">
                  <ArrowRight size={14} />
                  {row.observed &&
                  !["none", "unknown"].includes(row.observed) &&
                  row.match !== "已过期"
                    ? row.observed
                    : row.target}
                </b><small>
                  {row.right} · {row.observed &&
                  !["none", "unknown"].includes(row.observed) &&
                  row.match !== "已过期"
                    ? "实测映射"
                    : "配置值"}
                </small>
              </td>
              <td>
                {#if row.group}<button
                    aria-expanded={expanded.includes(row.id)}
                    onclick={() =>
                      (expanded = expanded.includes(row.id)
                        ? expanded.filter((id) => id !== row.id)
                        : [...expanded, row.id])}
                  >
                    {#if expanded.includes(row.id)}<ChevronDown
                        size={14}
                      />{:else}<ChevronRight size={14} />{/if} 互斥组
                  </button>{:else}{row.kind}{/if}
              </td><td>{row.match}</td><td>
                <span class={"badge " + row.tone}>
                  {#if row.tone === "green"}<CircleCheck
                      size={14}
                    />{:else if row.tone === "red"}<CircleX
                      size={14}
                    />{:else if row.tone === "gray"}<CirclePause
                      size={14}
                    />{:else}<CircleAlert size={14} />{/if}
                  {row.status}
                </span>
              </td>
              <td>
                {row.name || row.nicName || "—"}{#if row.binding}<small>
                    {row.purpose || "关联网卡"}
                  </small>{/if}
              </td><td class={"mini " + row.tone}>
                <span
                  class="route-icons"
                  title={row.kind === "SSH-R"
                    ? "远程监听 → SSH → 本机目标"
                    : row.kind === "SSH-L"
                      ? "本机监听 → SSH → 远端目标"
                      : "本机监听 → 目标设备"}
                >
                  {#if row.kind === "SSH-R"}<Server />{:else}<Monitor />{/if}
                  <ArrowRight />
                  {#if row.kind !== "Windows"}<Terminal /><ArrowRight />{/if}
                  {#if row.kind === "SSH-R"}<Monitor />{:else}<Server />{/if}
                </span>
              </td>
            </tr>
            {#if row.group && expanded.includes(row.id)}
              {#each row.candidates as c}
                <tr>
                  <td>
                    <span class="icon-text">
                      <CornerDownRight size={16} />
                      {c.id}
                    </span>
                  </td><td>
                    {c.target}
                  </td><td>
                    <span class="icon-text">
                      <Adapter wifi={c.binding?.wifi} name={c.nic} />
                      {c.nic}
                    </span>
                  </td><td>
                    优先级 {c.priority}
                  </td><td>
                    {c.reason !== "ok"
                      ? c.reason
                      : c.active
                        ? "已监听"
                        : row.chosen === c.id
                          ? "等待确认"
                          : "待命"}
                  </td><td colspan="2">{c.reach}</td>
                </tr>
              {/each}
            {/if}
          {/each}
        </tbody>
      </table>
      {#if !visible.length}
        <div class="empty">
          <b>
            {failure
              ? "无法连接本机服务"
              : !rows.length
                ? "尚无转发规则"
                : "没有匹配项"}
          </b>
          <p>
            {failure
              ? "请检查 PortWeave 服务状态与本机管理权限。"
              : !rows.length
                ? "创建 Windows 端口转发或 SSH 隧道。"
                : "请调整搜索条件或类型筛选。"}
          </p>
          {#if failure}<small>{failure}</small><button onclick={refresh}>
              重新连接
            </button>{/if}
        </div>
      {/if}
    </div>
  </section>
  {#if current}
    <section class="card detail">
      <div class="tools">
        <strong>{current.kind}　{current.name || current.listen}</strong><small>
          {current.sample
            ? "采集于 " +
              new Date(Number(current.sample) * 1000).toLocaleTimeString(
                "zh-CN",
              )
            : ""}
        </small>
        <div class="spacer"></div>
        {#if current.group}
          <select
            aria-label="调度模式"
            disabled={pending}
            value={current.group}
            onchange={(e) =>
              run(["mode", entry(current.listen), e.currentTarget.value])}
          >
            {#if !["auto", "hold"].includes(current.group) && !current.candidates.some((c) => "lock:" + c.id === current.group)}
              <option disabled value={current.group}>
                未知模式（{current.group}）
              </option>
            {/if}
            <option value="auto">自动优先级</option><option value="hold">
              保持当前
            </option>
            {#each current.candidates as c}<option value={"lock:" + c.id}>
                锁定 {c.id}
              </option>{/each}
          </select>
          {#if !current.enabled}<Group
              {network}
              {run}
              row={current}
              disabled={pending}
            />{/if}
        {:else if current.kind === "Windows" || !current.enabled}<button
            onclick={() => edit(current)}
          >
            编辑
          </button>{/if}
        <button
          disabled={pending}
          onclick={() =>
            run(action(current, current.enabled ? "disable" : "enable"))}
        >
          {current.enabled ? "停用" : "启用"}
        </button>
        {#if !current.enabled && current.binding}<button
            disabled={pending}
            onclick={() => run(action(current, "unbind"))}
          >
            解除网卡绑定
          </button>{/if}
        {#if !current.enabled}<button
            disabled={pending}
            class="danger"
            onclick={() => {
              if (confirm("确认删除已停用规则？"))
                run(action(current, "remove"));
            }}
          >
            删除
          </button>{/if}
      </div>
      <div class="split">
        <div class="path"><Topology row={current} /></div>
        <div class="compare">
          <div>保存配置 <b>{current.target}</b></div>
          <div>当前应生效 <b>{endpoint(current.desired)}</b></div>
          <div>
            实际观测 <b class={{ danger: current.match === "不一致" }}>
              {current.match === "已过期"
                ? "已过期"
                : endpoint(current.observed)}
            </b>
          </div>
          {#if current.binding}<div>网卡 <b>{current.nicName}</b></div>{/if}
          {#if current.blocked}<div>
              阻止原因 <b class="danger">{current.blocked}</b>
            </div>{/if}
          <div>目标可达性 <b>{current.reach || "未探测"}</b></div>
        </div>
      </div>
    </section>
  {/if}
  <footer>
    <span role="status">{message || "本地管理 · 每秒刷新"}</span><span>
      {visible.length} / {rows.length} 条
    </span>
  </footer>
</main>
<dialog bind:this={editor}>
  <form
    onsubmit={(e) => {
      e.preventDefault();
      save();
    }}
  >
    <h2>{editing ? "编辑规则" : "新建规则"}</h2>
    <label>
      转发类型<select
        bind:value={kind}
        disabled={editing}
        onchange={() => (listen = "")}
      >
        {#each kinds as k}<option>{k}</option>{/each}
      </select>
    </label>
    {#if kind !== "Windows"}
      <label>
        规则名称<input
          disabled={editing}
          required
          pattern="[a-z0-9_.\-]+"
          bind:value={name}
        />
      </label>
      <label>
        连接配置<select bind:value={profile}>
          <option value="">请选择连接</option>{#each profiles as p}<option
              value={p.name}
            >
              {p.name} · {p.host}:{p.port}
            </option>{/each}
        </select>
      </label>
    {/if}
    <label>
      {kind === "Windows" ? "监听端口或 IPv4:端口" : "监听 IP:端口"}<input
        required
        disabled={editing && kind === "Windows"}
        bind:value={listen}
        placeholder={kind === "Windows" ? "8080" : "127.0.0.1:8080"}
      />
    </label>
    <label>
      目标 IP:端口<input
        required
        oninput={() => (probe = false)}
        bind:value={target}
        placeholder="192.0.2.1:80"
      />
    </label>
    {#if kind === "Windows"}
      <label>
        <input type="checkbox" bind:checked={probe} />定时尝试连接此 TCP
        目标，仅用于显示可达性。固件升级端口请保持关闭。
      </label>
      <label>
        关联网卡<select
          bind:value={adapter}
          onchange={() => {
            ssid = "";
            cidr = "";
            same = true;
          }}
        >
          {#if !original}<option value="">不绑定 · 普通规则</option>{/if}
          {#if adapter && !nic}<option disabled value={adapter}>
              绑定不可用 · {adapter}
            </option>{/if}
          {#each options as item}<option value={item.id}>
              {item.name} · {item.type}
            </option>{/each}
        </select>
      </label>
      {#if adapter}
        <label>
          预期本机 CIDR<input
            placeholder="可选，如 192.0.2.0/24"
            bind:value={cidr}
          />
        </label>
        {#if nic?.wifi}<label>
            指定 SSID<input placeholder="可选，手动输入" bind:value={ssid} />
          </label>{/if}
        <label>
          同一子网<select bind:value={same}>
            <option value={true}>必须同一子网</option><option value={false}>
              允许跨网段
            </option>
          </select>
        </label>
        <small>
          始终验证系统实际出口。条件失效时撤销转发。解除绑定须先停用规则。
        </small>
      {/if}
    {/if}
    {#if listen.includes(":") && !listen.startsWith("127.")}
      <p class="danger">
        非回环监听可能允许其他设备访问。MCP
        白名单不保护此入口，请检查业务防火墙。
      </p>
    {/if}
    <Topology row={preview} preview />
    {#if formError}<p class="danger">{formError}</p>{/if}
    <div class="actions">
      <button type="button" onclick={() => editor.close()}>取消</button><button
        disabled={pending}
        class="primary"
      >
        {kind === "Windows" ? "保存并启用" : "保存为停用"}
      </button>
    </div>
  </form>
</dialog>
