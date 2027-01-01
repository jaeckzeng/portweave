<script>
  import Adapter from "./Adapter.svelte";
  import { encode } from "./state.js";
  let aliases = $state({}),
    purposes = $state({});
  let { network, run, disabled } = $props();
  let draft = $state({});
  let dialog = $state(),
    status = $state("");
  async function toggle() {
    status = (await run(["wifi", network.wifi ? "off" : "on"]))
      ? "已提交策略变更"
      : "更新失败，请查看服务状态";
  }
</script>

<button
  {disabled}
  onclick={() => {
    status = "";
    dialog.showModal();
  }}
>
  网卡与路由
</button>
<dialog bind:this={dialog}>
  <div class="topheading">
    <h2>网卡与路由</h2>
    <button onclick={() => dialog.close()}>关闭</button>
  </div>
  <section>
    <div class="topheading">
      <strong>Wi-Fi 被动监控 · {network.wifi ? "允许" : "关闭"}</strong>
      <button disabled={disabled || !network.time} onclick={toggle}>
        {network.wifi ? "关闭策略" : "允许监控"}
      </button>
    </div>
    <p>
      仅在存在已启用的 Wi-Fi
      关联规则时读取当前连接。关闭后撤销关联转发，保留绑定。不会扫描或切换热点。
    </p>
    <small role="status">{status}</small>
  </section>
  {#if !network.time}<p>尚无有效网卡快照</p>
  {:else}
    <small>
      采集于 {new Date(network.time * 1000).toLocaleTimeString("zh-CN")} · 路由由
      Windows 选择
    </small>
    {#each network.items as nic (nic.id)}
      <details>
        <summary>
          <span class="icon-text">
            <Adapter wifi={nic.wifi} name={nic.name} />
            <strong>{nic.name}</strong>
          </span>　{nic.type} · {nic.enabled !== "true"
            ? "已禁用"
            : nic.up === "true" && nic.connected === "true"
              ? "已连接"
              : "未连接"}
        </summary>
        <small>{nic.description} · {nic.id}</small>
        <form
          onsubmit={async (e) => {
            e.preventDefault();
            status = (await run([
              "label",
              nic.id,
              encode((aliases[nic.id] ?? nic.alias).trim()) || "-",
              encode((purposes[nic.id] ?? nic.purpose).trim()) || "-",
            ]))
              ? "已保存别名和用途"
              : "保存失败";
          }}
        >
          <label>
            网卡别名<input
              maxlength="64"
              value={aliases[nic.id] ?? nic.alias}
              oninput={(e) => (aliases[nic.id] = e.currentTarget.value)}
            />
          </label>
          <label>
            用途<input
              maxlength="64"
              value={purposes[nic.id] ?? nic.purpose}
              oninput={(e) => (purposes[nic.id] = e.currentTarget.value)}
            />
          </label>
          <button {disabled}>保存别名和用途</button>
        </form>
        <form
          onsubmit={async (e) => {
            e.preventDefault();
            const priority = draft[nic.id] ?? nic.priority;
            status = (await run(["priority", nic.id, String(priority)]))
              ? "已保存网卡优先级"
              : "优先级更新失败";
          }}
        >
          <label>
            调度优先级<input
              type="number"
              min="0"
              max="4294967295"
              required
              value={draft[nic.id] ?? nic.priority}
              oninput={(e) => (draft[nic.id] = e.currentTarget.value)}
            />
          </label>
          <button {disabled}>保存优先级</button>
          <small>数值越小越优先，不改变系统跃点。</small>
        </form>
        <dl>
          {#each [["地址 / 前缀", nic.addresses], ["网关", nic.gateways], ["DNS", nic.dns], ["MAC", nic.mac], ["DHCP v4", nic.dhcp4 === "true" ? "启用" : "关闭"], ["跃点 v4 / v6", nic.metric4 + " / " + nic.metric6], ["发送 / 接收 bps", nic.tx + " / " + nic.rx]] as field}
            <dt>{field[0]}</dt>
            <dd>{field[1] || "未知"}</dd>
          {/each}
          {#if nic.wifi}
            <dt>当前热点</dt>
            <dd>{network.wifi ? nic.ssid || "未采集或未知" : "策略关闭"}</dd>
            {#if network.wifi && nic.ssid}<dt>BSSID · 信号</dt>
              <dd>{nic.bssid} · {nic.signal}%</dd>{/if}
          {/if}
        </dl>
      </details>
    {/each}
  {/if}
</dialog>

<style>
  section {
    padding: 14px;
    background: #eff7f6;
    border-radius: 8px;
    margin-bottom: 14px;
  }
  h2,
  strong {
    color: #142e3d;
  }
  details {
    border-bottom: 1px solid var(--edge);
    padding: 12px 0;
    overflow-wrap: anywhere;
  }
  summary {
    cursor: pointer;
  }
  dl {
    display: grid;
    grid-template-columns: 140px 1fr;
    row-gap: 6px;
  }
  dt {
    color: var(--muted);
  }
  dd {
    margin: 0;
    font-family: Consolas, monospace;
  }
</style>
