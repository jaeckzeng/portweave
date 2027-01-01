<script>
  let { send, refresh } = $props();
  let history = $state("");
  let dialog = $state(),
    state = $state(""),
    failure = $state(""),
    busy = $state(false),
    confirm = $state("");
  async function readEvents() {
    try {
      history = await send("events");
    } catch (e) {
      failure = String(e);
    }
  }
  async function control(op) {
    busy = true;
    failure = "";
    confirm = "";
    try {
      state = await send("service", op);
      await refresh();
    } catch (e) {
      failure = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<button
  onclick={() => {
    dialog.showModal();
    control("status");
  }}
>
  服务管理
</button>
<dialog bind:this={dialog}>
  <div class="topheading">
    <h2>Windows 服务</h2>
    <button onclick={() => dialog.close()}>关闭</button>
  </div>
  <p>
    主服务负责配置、SSH 与 MCP，PortWeaveRoutes 负责 Windows 转发和网络调度。
  </p>
  {#if state}<pre>{state}</pre>{/if}
  {#if failure}<p class="danger">请检查安装状态和管理权限。{failure}</p>{/if}
  <p>
    Windows
    服务已关联此安装目录。请勿直接移动、重命名或删除该目录。更换位置请通过安装程序迁移或重新注册服务。
  </p>
  {#if confirm}
    <p class="danger">
      这会断开所有 SSH 隧道、停止 MCP
      并撤销自有映射。配置将保留，启动时重新验证。
    </p>
    <div class="actions">
      <button onclick={() => (confirm = "")}>取消</button><button
        class="primary"
        onclick={() => control(confirm)}
      >
        确认{confirm === "stop" ? "停止" : "重启"}
      </button>
    </div>
  {:else}
    <div class="actions">
      <button disabled={busy} onclick={() => control("status")}>
        刷新
      </button><button disabled={busy} onclick={() => control("start")}>
        启动
      </button><button disabled={busy} onclick={() => (confirm = "stop")}>
        停止
      </button><button disabled={busy} onclick={() => (confirm = "restart")}>
        重启并恢复
      </button>
    </div>
  {/if}
  <details
    ontoggle={(e) => {
      if (e.currentTarget.open) readEvents();
    }}
  >
    <summary>本地状态变更记录</summary>
    <p>仅供本机排查。记录中包含规则标识，反馈前请脱敏。</p>
    <button onclick={readEvents}>更新记录</button>
    <pre>{history}</pre>
  </details>
</dialog>

<style>
  h2 {
    color: #142e3d;
  }
  pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #eff5f6;
    border-radius: 8px;
    padding: 14px;
    line-height: 1.8;
  }
</style>
