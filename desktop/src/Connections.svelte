<script>
  import { invoke } from "@tauri-apps/api/core";
  import { credentials } from "./state.js";
  let { profiles, send, refresh, disabled } = $props();
  let dialog = $state(),
    busy = $state(false),
    client = $state(""),
    keys = $state([]),
    feedback = $state(""),
    failed = $state(false);
  let name = $state(""),
    host = $state(""),
    port = $state(22),
    user = $state(""),
    key = $state(""),
    pin = $state(""),
    verified = $state(false);
  let mode = $state("列表"),
    active = $state(""),
    alias = $state(""),
    impact = $state(""),
    previous = $state("");
  const ssh = (...args) => send("ssh", ...args);
  async function load() {
    keys = [];
    client = await ssh("client").catch(
      () => "客户端不可用或未通过验证，请重新选择或修复安装。",
    );
    keys = credentials(await ssh("keys"));
  }
  async function perform(fn) {
    if (busy) return;
    busy = true;
    failed = false;
    feedback = "";
    try {
      feedback = await fn();
      mode = "列表";
      await refresh();
      await load();
    } catch (e) {
      failed = true;
      feedback = String(e);
    } finally {
      busy = false;
    }
  }
  function show() {
    mode = "列表";
    client = "";
    keys = [];
    dialog.showModal();
    perform(async () => "");
  }
  function begin(next, item) {
    feedback = "";
    mode = next;
    active = item;
    key = "";
    verified = false;
  }
  async function testConnection(profile) {
    const token = await ssh("test", profile);
    for (let count = 0; count < 100; count++) {
      await new Promise((resolve) => setTimeout(resolve, 300));
      const result = await ssh("test-result", token);
      if (result === "authenticated")
        return profile + " · SSH 公钥认证成功，未测试转发权限";
      if (result !== "pending") throw Error("SSH 连接测试失败 · " + result);
    }
    throw Error("未在时限内确认认证结果");
  }
  async function replace(profile) {
    busy = true;
    try {
      const result = await ssh("profile-impact", profile);
      const match =
        /^profile=([^ ]+) credential=([a-f0-9]{32}) rules=(.*)$/i.exec(result);
      if (!match || match[1] !== profile) throw Error("无法核对引用");
      previous = match[2].toLowerCase();
      impact = match[3] || "无";
      begin("替换凭证", profile);
    } catch (e) {
      feedback = String(e);
      failed = true;
    } finally {
      busy = false;
    }
  }
  function save() {
    if (mode === "新建连接") {
      const [type, blob] = pin.trim().split(/\s+/);
      if (!type || !blob || !verified) {
        failed = true;
        feedback = "请核实完整的服务器公钥";
        return;
      }
      perform(async () => {
        const result = await ssh(
          "profile",
          name,
          host,
          String(port),
          user,
          key,
          type,
          blob,
        );
        name = host = user = pin = "";
        port = 22;
        return "已保存 · " + result;
      });
    } else if (mode === "替换凭证" && verified)
      perform(async () => {
        await ssh("profile-rekey", active, previous, key);
        return "已替换 " + active + " 的凭证";
      });
    else if (mode === "编辑别名")
      perform(async () => {
        await ssh("alias", active, alias);
        return "已保存别名";
      });
    else if (mode === "删除连接" || mode === "删除凭证")
      perform(async () => {
        await ssh(
          mode === "删除连接" ? "profile-remove" : "key-remove",
          active,
        );
        return "删除成功";
      });
  }
</script>

<button {disabled} onclick={show}>SSH 管理</button>
<dialog
  bind:this={dialog}
  oncancel={(e) => {
    if (busy) e.preventDefault();
  }}
>
  <div class="topheading">
    <h2>SSH 管理</h2>
    <button disabled={busy} onclick={() => dialog.close()}>关闭</button>
  </div>
  {#if busy}<p role="status">等待本机操作完成…</p>{/if}
  {#if feedback}<p role="status" class={{ danger: failed }}>{feedback}</p>{/if}
  {#if mode === "列表"}
    <section>
      <div class="topheading">
        <strong>OpenSSH 客户端</strong>
        <div class="spacer"></div>
        {#each [["bundled", "随附版"], ["system", "系统版"]] as option}
          <button
            class={{ chosen: client.startsWith("client=" + option[0] + " ") }}
            disabled={busy}
            onclick={() =>
              perform(async () => {
                await ssh("client", option[0]);
                return "已切换，下次连接生效";
              })}
          >
            {option[1]}
          </button>
        {/each}
      </div>
      <p>{client}</p>
      <small>切换在下次连接时生效，现有隧道保持运行。</small>
    </section>
    <section>
      <div class="topheading">
        <strong>连接配置 · {profiles.length}</strong><button
          disabled={busy}
          onclick={() => begin("新建连接", "")}
        >
          新建连接
        </button>
      </div>
      {#each profiles as p}
        <article>
          <div>
            <b>{p.name}　{p.user}@{p.host}:{p.port}</b><small>{p.pin}</small>
          </div>
          <button
            disabled={busy}
            onclick={() => perform(() => testConnection(p.name))}
          >
            测试连接
          </button>
          <button disabled={busy} onclick={() => replace(p.name)}>
            替换凭证
          </button>
          <button disabled={busy} onclick={() => begin("删除连接", p.name)}>
            删除
          </button>
        </article>
      {/each}
    </section>
    <section>
      <div class="topheading">
        <strong>SSH 凭证 · {keys.length}</strong>
        <button
          disabled={busy}
          onclick={() =>
            perform(async () => "已导入 · " + (await invoke("import_key")))}
        >
          导入私钥
        </button>
      </div>
      <p>
        选择本机 OpenSSH Ed25519 文件。加密密钥在 Windows
        对话框输入口令，核实指纹后选择托管或仅本次服务解锁。临时凭证锁定后，重新导入同一文件并选择“否”即可解锁。
      </p>
      {#each keys as k}
        <article>
          <div>
            <b>
              {k.alias || k.id} · {!k.managed
                ? k.available
                  ? "临时解锁 · 服务停止后锁定"
                  : "已锁定 · 请重新导入"
                : k.available
                  ? "已托管，可解密"
                  : "托管解密失败"}
            </b>
            <small>{k.pin}</small><small>
              引用连接　{k.refs.join("、") || "无"}
            </small>
          </div>
          <button
            disabled={busy || !k.available}
            onclick={() => {
              alias = k.alias;
              begin("编辑别名", k.id);
            }}
          >
            别名
          </button>
          <button
            disabled={busy || !!k.refs.length || (k.managed && !k.available)}
            onclick={() => begin("删除凭证", k.id)}
          >
            删除
          </button>
        </article>
      {/each}
    </section>
  {:else}
    <form
      onsubmit={(e) => {
        e.preventDefault();
        save();
      }}
    >
      <h3>{mode}　{active}</h3>
      {#if mode === "编辑别名"}
        <label>
          别名<input
            required
            pattern="[a-z0-9_.\-]+"
            maxlength="48"
            bind:value={alias}
          />
        </label>
      {:else if mode.startsWith("删除")}
        <p>删除后无法恢复。服务会再次核对引用关系，仍在使用时拒绝删除。</p>
      {:else}
        {#if mode === "新建连接"}
          <label>
            配置名称<input
              required
              maxlength="48"
              pattern="[a-z0-9_.\-]+"
              bind:value={name}
            />
          </label>
          <label>服务器地址<input required bind:value={host} /></label>
          <label>
            SSH 端口<input
              required
              type="number"
              min="1"
              max="65535"
              bind:value={port}
            />
          </label>
          <label>用户名<input required bind:value={user} /></label>
          <label>
            服务器公钥<input
              required
              placeholder="ssh-ed25519 AAAA…"
              bind:value={pin}
              oninput={() => (verified = false)}
            />
          </label>
        {:else}
          <p>仅更改连接 {active}。请先停止关联规则。影响范围　{impact}</p>
        {/if}
        <label>
          SSH 凭证<select
            required
            bind:value={key}
            onchange={() => (verified = false)}
          >
            <option value="">请选择</option>
            {#each keys.filter((k) => k.available && (mode === "新建连接" || k.id !== previous)) as k}
              <option value={k.id}>{k.alias || k.id} · {k.pin}</option>
            {/each}
          </select>
        </label>
        <label class="approval">
          <input
            type="checkbox"
            required
            bind:checked={verified}
          />已从可信渠道核对服务器身份，允许此连接使用所选密钥
        </label>
      {/if}
      <div class="actions">
        <button
          type="button"
          disabled={busy}
          onclick={() => {
            mode = "列表";
            feedback = "";
          }}
        >
          返回
        </button><button class="primary" disabled={busy}>确认{mode}</button>
      </div>
    </form>
  {/if}
</dialog>

<style>
  section {
    padding: 16px 0;
    border-top: 1px solid var(--edge);
  }
  h2 {
    color: #142e3d;
    margin: 0 0 10px;
  }
  strong {
    color: #142e3d;
    font-size: 15px;
  }
  article {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 12px;
  }
  article div {
    flex: 1;
    min-width: 0;
  }
  p,
  article {
    overflow-wrap: anywhere;
    font-size: 13px;
  }
  select {
    min-width: 0;
  }
  .approval {
    display: flex;
    gap: 8px;
  }
</style>
