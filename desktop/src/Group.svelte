<script>
  import Plus from "@lucide/svelte/icons/plus";
  import ArrowRight from "@lucide/svelte/icons/arrow-right";
  import { encode, entry, socket } from "./state.js";
  let { network, run, disabled, row = null, rows = [] } = $props();
  let dialog = $state(),
    port = $state(""),
    mode = $state("auto"),
    candidates = $state([]),
    error = $state("");
  let options = $derived(network.items.filter((n) => !n.wifi || network.wifi));
  function add() {
    let serial = 1;
    while (candidates.some((c) => c.id === "path" + serial)) serial++;
    candidates.push({
      id: "path" + serial,
      target: "",
      adapter: "",
      cidr: "",
      ssid: "",
      same: true,
      probe: false,
    });
  }
  function show() {
    port = entry(row?.listen);
    mode = row?.group || "auto";
    candidates =
      row?.candidates.map((c) => ({
        ...c.binding,
        adapter: c.binding.id,
        id: c.id,
        target: c.target,
        probe: c.probe,
        previous: c.binding,
      })) || [];
    if (!row) {
      add();
      add();
    }
    error = "";
    dialog.showModal();
  }
  async function save() {
    if (
      !row &&
      rows.some((r) => r.kind === "Windows" && r.listen === socket(port))
    ) {
      error = "该入口已存在";
      return;
    }
    const words = ["group", port, mode];
    for (const c of candidates) {
      const nic = options.find((n) => n.id === c.adapter);
      if (!nic) {
        error = "请为所有候选选择可用网卡";
        return;
      }
      const bytes =
        c.previous?.ssid === c.ssid ? c.previous.raw : encode(c.ssid);
      if (nic.wifi && bytes.length > 64) {
        error = "SSID 超过 32 字节";
        return;
      }
      const binding = [
        c.adapter,
        nic.wifi ? "wifi" : "wired",
        c.cidr || "-",
        c.same ? "same" : "routed",
        nic.wifi && bytes ? bytes : "-",
      ].join(",");
      words.push([c.id, c.target, binding, c.probe ? "tcp" : "off"].join(";"));
    }
    if (await run(words)) dialog.close();
    else error = "保存失败，请检查入口冲突、候选标识与网卡配置。";
  }
</script>

<button {disabled} onclick={show}>{row ? "编辑组" : "新建互斥组"}</button>
<dialog bind:this={dialog}>
  <form
    onsubmit={(e) => {
      e.preventDefault();
      save();
    }}
  >
    <h2>{row ? "编辑互斥组" : "新建互斥组"}</h2>
    <label>
      共享监听入口<input
        required
        placeholder="端口或 IPv4:端口"
        maxlength="21"
        bind:value={port}
        disabled={!!row}
      />
    </label>
    <label>
      调度模式<select bind:value={mode}>
        <option value="auto">自动优先级 · 恢复稳定 3 秒后抢占</option>
        <option value="hold">保持当前</option>
        {#each candidates as c}<option value={"lock:" + c.id}>
            锁定 {c.id}
          </option>{/each}
      </select>
    </label>
    <small>同优先级按候选顺序首次选择。切换可能中断已有连接。</small>
    {#each candidates as c, i}
      <fieldset>
        <legend>候选 {i + 1}</legend>
        <label>
          候选标识<input
            required
            maxlength="48"
            pattern="[a-z0-9_.\-]+"
            bind:value={c.id}
          />
        </label>
        <label>
          目标 IP:端口<input
            required
            bind:value={c.target}
            placeholder="192.0.2.1:22"
          />
        </label>
        <label>
          指定网卡<select required bind:value={c.adapter}>
            <option value="">请选择</option>
            {#each options as item}<option value={item.id}>
                {item.name} · {item.type}
              </option>{/each}
          </select>
        </label>
        <label>本机 CIDR<input placeholder="可选" bind:value={c.cidr} /></label>
        {#if options.find((n) => n.id === c.adapter)?.wifi}<label>
            SSID<input bind:value={c.ssid} placeholder="可选，手动输入" />
          </label>{/if}
        <div class="choices">
          <label>
            <input type="checkbox" bind:checked={c.same} />要求同一子网
          </label>
          <label>
            <input type="checkbox" bind:checked={c.probe} />定时 TCP 探测
          </label>
          <button
            type="button"
            disabled={candidates.length === 1}
            onclick={() => candidates.splice(i, 1)}
          >
            移除候选
          </button>
        </div>
        {#if c.probe}<small class="danger">
            探测会主动连接目标端口，固件升级和私有协议请关闭。
          </small>{/if}
      </fieldset>
    {/each}
    <button type="button" onclick={add}><Plus size={15} /> 增加候选</button>
    {#if port.includes(":") && !port.startsWith("127.")}
      <p class="danger">非回环端口可能向其他设备开放，请检查业务防火墙。</p>
    {/if}
    <h3>配置预览 · 尚未部署</h3>
    {#each candidates as c}<p>
        本机 {socket(port || "—")}
        <ArrowRight size={14} />
        {c.id} · {options.find((n) => n.id === c.adapter)?.name || "未选择"}
        <ArrowRight size={14} />
        {c.target || "—"}
      </p>{/each}
    {#if error}<p class="danger">{error}</p>{/if}
    <div class="actions">
      <button type="button" onclick={() => dialog.close()}>取消</button><button
        class="primary"
        disabled={disabled || !candidates.length}
      >
        保存为停用组
      </button>
    </div>
  </form>
</dialog>

<style>
  fieldset {
    border: 1px solid var(--edge);
    border-radius: 8px;
    margin: 15px 0;
    padding: 8px 18px;
  }
  legend {
    font-weight: 600;
    color: var(--accent);
  }
  label {
    margin: 8px 0;
  }
  .choices,
  .choices label {
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
  }
  p {
    overflow-wrap: anywhere;
  }
</style>
