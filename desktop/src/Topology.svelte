<script>
  /**
   * @typedef {Object} Props
   * @property {any} row
   * @property {boolean} [preview]
   */

  /** @type {Props} */
  let { row, preview = false } = $props();
  let known = $derived(
    !preview &&
      row.observed &&
      !["unknown", "none"].includes(row.observed) &&
      row.match !== "已过期",
  );
  let tone = $derived(
    preview
      ? "gray"
      : row.error
        ? "red"
        : known && row.ready === "true"
          ? "green"
          : "gray",
  );
</script>

<div class="topheading">
  <b>{preview ? "配置预览" : known ? "观测拓扑" : "配置路径 · 未确认"}</b><span>
    {preview ? "尚未部署" : row.error || row.status}
  </span>
</div>
{#if row.group}
  {#each row.candidates as c}
    <div
      class="diagram {c.active
        ? 'green'
        : c.reason === 'ok'
          ? 'gray'
          : 'amber'}"
    >
      <div class="device">
        <small>本机 · 共享入口</small><strong>{row.listen}</strong>
      </div>
      <svg viewBox="0 0 60 16" aria-label="候选分支">
        <path d="M0 8H56M49 2L56 8L49 14" />
      </svg>
      <div class="device engine">
        <small>{c.id} · 优先级 {c.priority}</small><strong>
          {c.nic}
        </strong><small>
          {c.reason !== "ok"
            ? c.reason
            : c.active
              ? "已监听"
              : row.chosen === c.id
                ? "等待确认"
                : "待命"}
        </small>
      </div>
      <svg viewBox="0 0 60 16" aria-label="业务方向">
        <path d="M0 8H56M49 2L56 8L49 14" />
      </svg>
      <div class="device">
        <small>{c.active ? "实际映射" : "候选配置"}</small><strong>
          {c.target}
        </strong><small>{c.reach}</small>
      </div>
    </div>
  {/each}
{:else}
  <div class="diagram {tone}">
    <div class="device">
      <small>{row.left} · 监听</small><strong>
        {row.listen || "—"}
      </strong>{#if row.listen?.startsWith("0.0.0.0:")}<small>
          全部接口 · 不可作为目的地址
        </small>{/if}
    </div>
    <svg viewBox="0 0 60 16" aria-label="业务发起方向">
      <path d="M0 8H56M49 2L56 8L49 14" />
    </svg>
    <div class="device engine">
      <small>{row.via}</small><strong>{row.detail}</strong>
    </div>
    <svg viewBox="0 0 60 16" aria-label="业务发起方向">
      <path d="M0 8H56M49 2L56 8L49 14" />
    </svg>
    <div class="device">
      <small>{row.right} · 目标{known ? "" : "（配置值）"}</small><strong>
        {known ? row.observed : row.target || "—"}
      </strong>
    </div>
  </div>
{/if}
