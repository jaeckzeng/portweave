<script>
  import { entry } from "./state.js";
  let { send, network, rows, disabled } = $props();
  let dialog = $state(),
    busy = $state(false),
    info = $state(null),
    error = $state(""),
    secret = $state(""),
    confirming = $state(false);
  let lan = $state(false),
    listen = $state("127.0.0.1:9741"),
    host = $state(""),
    cert = $state(""),
    sources = $state("");
  let resource = $state(""),
    access = $state(""),
    port = $state(22),
    protocol = $state("ssh");
  const cmd = (...words) => send("mcp", ...words);
  function identifier(row) {
    return row.kind !== "Windows"
      ? "ssh:" + row.name
      : (row.group ? "group:" : "tcp:") + entry(row.listen).replace(":", "@");
  }
  let tunnels = $derived(
    rows.map((r) => ({ id: identifier(r), name: r.kind + " · " + r.listen })),
  );
  let resources = $derived.by(() => {
    const all = [...tunnels];
    for (const r of rows) {
      for (const c of r.candidates || [])
        all.push({
          id: "candidate:" + entry(r.listen).replace(":", "@") + ":" + c.id,
          name: "候选 " + c.id + " · " + c.target,
        });
    }
    for (const n of network.items)
      all.push({ id: "nic:" + n.id, name: "网卡 · " + n.name });
    for (const id of info?.grants || [])
      if (!all.some((x) => x.id === id))
        all.push({ id, name: "离线或未知资源" });
    return all;
  });
  function clear() {
    secret = "";
    confirming = false;
    error = "";
  }
  async function submit(...words) {
    if (busy) return;
    busy = true;
    clear();
    try {
      if (words.length) {
        const result = await cmd(...words);
        if (words[0] === "rotate") secret = result;
      }
      info = JSON.parse(await cmd("status"));
      lan = !!info.certificate;
      listen = info.listen || "127.0.0.1:9741";
      host = info.host || "";
      cert = info.certificate || "";
      sources = info.sources.join(" ");
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }
  function toggle() {
    listen = lan ? "" : "127.0.0.1:9741";
    sources = "";
    host = "";
    cert = "";
  }
  function enable() {
    const allow = sources
      .trim()
      .split(/[\s,]+/)
      .filter(Boolean);
    if (lan) submit("lan", listen, host, cert, ...allow);
    else submit("local", listen);
  }
</script>

<button
  {disabled}
  onclick={() => {
    clear();
    info = null;
    dialog.showModal();
    submit();
  }}
>
  只读 MCP
</button>
<dialog
  bind:this={dialog}
  onclose={clear}
  oncancel={(e) => {
    if (busy) e.preventDefault();
  }}
>
  <div class="topheading">
    <h2>只读 MCP</h2>
    <button disabled={busy} onclick={() => dialog.close()}>关闭</button>
  </div>
  {#if error}<p class="danger" role="alert">{error}</p>{/if}
  {#if info}
    <section>
      <div class="topheading">
        <strong>{info.running ? "监听中 · " + info.listen : "已关闭"}</strong>
        {#if info.running}<button disabled={busy} onclick={() => submit("off")}>
            关闭监听
          </button>{/if}
        <button disabled={busy} onclick={() => (confirming = true)}>
          {info.has_token ? "轮换令牌" : "生成令牌"}
        </button>
      </div>
      {#if info.error}<p class="danger">{info.error}</p>{/if}
      {#if confirming}<p>新令牌只显示一次，原令牌将立即失效。</p>
        <button disabled={busy} onclick={() => submit("rotate")}>
          确认生成
        </button>
        <button onclick={() => (confirming = false)}>取消</button>
      {/if}
      {#if secret}
        <p>
          保存在客户端的秘密存储中，不要附在反馈里。关闭此页或执行下一操作后将不再显示。
        </p>
        <input
          class="token"
          readonly
          aria-label="一次性显示的令牌"
          value={secret}
          onclick={(e) => e.currentTarget.select()}
        />
        <button onclick={clear}>隐藏令牌</button>
      {/if}
      <form
        onsubmit={(e) => {
          e.preventDefault();
          enable();
        }}
      >
        <label>
          访问模式<select
            bind:value={lan}
            onchange={() => {
              listen = "";
              sources = "";
              host = "";
              cert = "";
              queueMicrotask(toggle);
            }}
          >
            <option value={false}>仅本机 · 需要令牌</option><option
              value={true}
            >
              局域网 · HTTPS 和令牌
            </option>
          </select>
        </label>
        <label>
          监听 IP:端口<input
            required
            bind:value={listen}
            placeholder={lan ? "192.0.2.10:9741" : "127.0.0.1:9741"}
          />
        </label>
        {#if lan}
          <label>
            证书主机名<input
              required
              bind:value={host}
              placeholder="设备 DNS 名称或 IP"
            />
          </label>
          <label>
            证书 SHA-256<input
              required
              minlength="64"
              maxlength="64"
              bind:value={cert}
              placeholder="本地计算机个人证书的指纹"
            />
          </label>
          <label>
            允许来源<input
              required
              bind:value={sources}
              placeholder="单 IP 或 CIDR，以空格分隔"
            />
          </label>
          <small>
            通配地址会监听所有接口。白名单只保护
            MCP，不限制转发业务。不会自动放行防火墙。
          </small>
        {/if}
        <div class="actions">
          <button class="primary" disabled={busy || !info.has_token}>
            {info.running ? "更新监听" : "启用监听"}
          </button>
        </div>
      </form>
    </section>
    <section>
      <h3>逐项授权</h3>
      <p>
        授权规则不会同时公开网卡信息。互斥组与候选须分别授权。关闭监听后仍保留授权记录。
      </p>
      {#each resources as item (item.id)}
        <div class="resource">
          <div>{item.name}<small>{item.id}</small></div>
          <button
            disabled={busy || (!info.running && !info.grants.includes(item.id))}
            class={{ danger: info.grants.includes(item.id) }}
            onclick={() =>
              submit(
                info.grants.includes(item.id) ? "revoke" : "grant",
                item.id,
              )}
          >
            {info.grants.includes(item.id) ? "撤销授权" : "允许读取"}
          </button>
        </div>
      {/each}
    </section>
    <section>
      <h3>调试入口</h3>
      <p>
        填写客户端实际使用的地址。配置入口不会授予访问权限，也不会发起网络探测。
      </p>
      {#each Object.entries(info.endpoints) as [id, value]}
        <div class="resource">
          <span>
            {id} · {value.protocol} · {value.host}:{value.port}
          </span><button
            disabled={busy}
            onclick={() => submit("endpoint-remove", id)}
          >
            移除入口
          </button>
        </div>
      {/each}
      <form
        onsubmit={(e) => {
          e.preventDefault();
          submit("endpoint", resource, access, String(port), protocol);
        }}
      >
        <label>
          规则或互斥组<select required bind:value={resource}>
            <option value="">请选择</option>
            {#each tunnels as t}<option value={t.id}>{t.name}</option>{/each}
          </select>
        </label>
        <label>访问主机<input required bind:value={access} /></label>
        <label>
          访问端口<input
            type="number"
            required
            min="1"
            max="65535"
            bind:value={port}
          />
        </label>
        <label>业务协议<input required bind:value={protocol} /></label>
        <button disabled={busy}>保存入口</button>
      </form>
    </section>
  {/if}
</dialog>

<style>
  h2,
  strong {
    color: #142e3d;
  }
  h3 {
    margin-top: 0;
  }
  section {
    border-top: 1px solid var(--edge);
    padding: 16px 0;
  }
  .token {
    width: 100%;
    font:
      13px Consolas,
      monospace;
    margin-bottom: 8px;
  }
  .resource {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    margin: 10px 0;
    overflow-wrap: anywhere;
  }
</style>
