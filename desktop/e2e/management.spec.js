import { test, expect } from "@playwright/test";
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.sent = [];
    window.__TAURI_INTERNALS__ = {
      invoke: async (command, args) => {
        if (command === "import_key") {
          window.sent.push([command, args]);
          return "credential imported";
        }
        const text = args.words.join(" ");
        window.sent.push(text);
        if (text === "wifi on") window.policy = true;
        if (text === "interfaces")
          return [
            "interfaces wifi=" + Boolean(window.policy) + " sampled=1",
            "a".repeat(32) +
              " type=ethernet name=4c414e up=true enabled=true connected=true",
            "b".repeat(32) +
              " type=wifi name=57494649 up=true enabled=true connected=true",
          ].join("\n");
        if (text === "mcp status")
          return JSON.stringify({
            running: true,
            has_token: true,
            grants: window.grants || [],
            sources: [],
            endpoints: {},
          });
        if (text.startsWith("mcp grant ")) window.grants = [args.words[2]];
        if (text.startsWith("mcp revoke ")) window.grants = [];
        if (text === "mcp rotate") return "f".repeat(64);
        if (text === "snapshot")
          return [
            "rules",
            "127.0.0.1:8080 configured=192.0.2.3:80 enabled=true desired=192.0.2.3:80 observed=192.0.2.3:80 config_state=Match listener_ready=true revision=2 error=None sampled=" +
              Math.floor(Date.now() / 1000),
            "127.0.0.1:8554 configured=192.0.2.3:22 enabled=true group=auto candidates=usb;192.0.2.3:22;" +
              "a".repeat(32) +
              ",wired,-,same,-;off;10;ok;not_checked|backup;192.0.2.4:22;" +
              "b".repeat(32) +
              ",wifi,-,same,-;off;20;PolicyDisabled;not_checked selected=usb blocked=none desired=192.0.2.3:22 observed=192.0.2.3:22 config_state=Match listener_ready=true revision=1 error=None sampled=" +
              Math.floor(Date.now() / 1000),
            "ssh",
            "camera on lab R 127.0.0.1:9090 192.0.2.1:8080 client=system signed=true listener_ready=unknown",
            "profiles",
            "lab ssh.example 2222 demo fingerprint",
          ].join("\n");
        if (text === "ssh client")
          return "client=system path=system version=OpenSSH";
        if (text === "ssh keys")
          return (
            "keys\ncredential " +
            "a".repeat(32) +
            " ed25519 SHA256:example alias=fixture profiles=lab managed=true\ncredential " +
            "b".repeat(32) +
            " ed25519 unavailable alias=- profiles= managed=true"
          );
        if (text === "ssh profile-impact lab")
          return "profile=lab credential=" + "a".repeat(32) + " rules=camera";
        return "saved";
      },
    };
  });
  await page.setViewportSize({ width: 980, height: 660 });
  await page.goto("/");
});
test("selection survives polling and preview sends the reviewed rule", async ({
  page,
}) => {
  await page.getByText("camera", { exact: true }).click();
  await expect
    .poll(() =>
      page.evaluate(() => window.sent.filter((s) => s === "snapshot").length),
    )
    .toBeGreaterThan(1);
  await expect(page.locator(".detail")).toContainText("camera");
  await page.getByRole("button", { name: /新建规则/ }).click();
  await page.getByPlaceholder("8080", { exact: true }).fill("8111");
  await page.getByPlaceholder("192.0.2.1:80").fill("192.0.2.9:88");
  await expect(page.locator("dialog[open] .diagram")).toContainText(
    "192.0.2.9:88",
  );
  await page.getByText("保存并启用").click();
  await expect
    .poll(() => page.evaluate(() => window.sent))
    .toContain("set 8111 192.0.2.9:88");
  expect(
    await page.evaluate(() => document.body.scrollWidth),
  ).toBeLessThanOrEqual(980);
});
test("credential references, replacement scope, consent and native import boundary", async ({
  page,
}) => {
  await page.getByText("SSH 管理", { exact: true }).first().click();
  const ui = page.locator("dialog[open]");
  await expect(ui.getByText(/托管解密失败/)).toBeVisible();
  await expect(
    ui.locator("article").filter({ hasText: "fixture" }).getByText("删除"),
  ).toBeDisabled();
  await ui.getByText("替换凭证").click();
  await expect(ui).toContainText("camera");
  await ui.getByText("返回").click();
  await ui.getByText("导入私钥").click();
  await expect(ui).toContainText("已导入");
  expect(await page.evaluate(() => window.sent.find(Array.isArray))).toEqual([
    "import_key",
    {},
  ]);
  await ui.getByText("新建连接").click();
  await ui.getByLabel("配置名称").fill("test");
  await ui.getByLabel("服务器地址").fill("ssh.example");
  await ui.getByLabel("用户名").fill("example");
  await ui.getByPlaceholder(/ssh-ed25519/).fill("ssh-ed25519 example");
  await ui.locator("select").selectOption("a".repeat(32));
  await ui.getByText("确认新建连接").click();
  expect(
    await page.evaluate(() =>
      window.sent.some(
        (s) => typeof s === "string" && s.startsWith("ssh profile "),
      ),
    ),
  ).toBe(false);
  await ui.getByRole("checkbox").check();
  await ui.getByText("确认新建连接").click();
  await expect
    .poll(() => page.evaluate(() => window.sent))
    .toContain(
      "ssh profile test ssh.example 22 example " +
        "a".repeat(32) +
        " ssh-ed25519 example",
    );
});
test("Wi-Fi is opt-in and SSID is submitted as UTF-8 bytes", async ({
  page,
}) => {
  const create = page.getByRole("button", { name: /新建规则/ });
  await create.click();
  const ui = page.locator("dialog[open]");
  await expect(ui.getByLabel("关联网卡")).not.toContainText("WIFI");
  await ui.getByText("取消").click();
  await page.getByRole("button", { name: "网卡与路由" }).click();
  await ui.getByText("允许监控").click();
  await expect(ui.getByText("关闭策略")).toBeVisible();
  await ui.getByRole("button", { name: "关闭", exact: true }).click();
  await create.click();
  await ui.getByLabel("关联网卡").selectOption("b".repeat(32));
  await ui.getByLabel("指定 SSID").fill("相机 2");
  await ui.getByPlaceholder("8080", { exact: true }).fill("8200");
  await ui.getByPlaceholder("192.0.2.1:80").fill("192.0.2.1:22");
  await ui.getByText("保存并启用").click();
  await expect
    .poll(() => page.evaluate(() => window.sent))
    .toContain(
      "associate 8200 192.0.2.1:22 " +
        "b".repeat(32) +
        ",wifi,-,same," +
        Buffer.from("相机 2").toString("hex"),
    );
});
test("group inline candidate status, mode changes and editing preview", async ({
  page,
}) => {
  await page
    .locator("tbody")
    .getByRole("button", { name: /互斥组/ })
    .click();
  await expect(page.locator("tbody")).toContainText("Wi-Fi 策略关闭");
  await expect(page.locator(".detail .diagram.green")).toHaveCount(1);
  await page
    .locator(".detail")
    .getByLabel("调度模式")
    .selectOption("lock:backup");
  await expect
    .poll(() => page.evaluate(() => window.sent))
    .toContain("mode 8554 lock:backup");
  await page.getByRole("button", { name: "新建互斥组" }).click();
  const ui = page.locator("dialog[open]");
  await ui.getByLabel("共享监听入口").fill("9123");
  for (let i = 0; i < 2; i++) {
    const item = ui.locator("fieldset").nth(i);
    await item.getByLabel("目标 IP:端口").fill("192.0.2." + (i + 3) + ":80");
    await item.getByLabel("指定网卡").selectOption("a".repeat(32));
    await expect(item.getByRole("checkbox", { name: /TCP/ })).not.toBeChecked();
  }
  await expect(ui).toContainText("127.0.0.1:9123");
  await ui.getByText("保存为停用组").click();
  await expect
    .poll(() =>
      page.evaluate(() =>
        window.sent.some(
          (s) => s.startsWith("group 9123 auto path1;") && s.endsWith(";off"),
        ),
      ),
    )
    .toBe(true);
});
test("MCP grants are independent and rotation does not persist the token", async ({
  page,
}) => {
  await page.getByRole("button", { name: "只读 MCP" }).click();
  const ui = page.locator("dialog[open]");
  const group = ui.locator(".resource").filter({ hasText: "group:8554" });
  await group.getByText("允许读取").click();
  await expect(group.getByText("撤销授权")).toBeVisible();
  await expect(
    ui
      .locator(".resource")
      .filter({ hasText: "candidate:8554:usb" })
      .getByText("允许读取"),
  ).toBeVisible();
  await group.getByText("撤销授权").click();
  await expect(group.getByText("允许读取")).toBeVisible();
  await ui.getByText("轮换令牌").click();
  await ui.getByText("确认生成").click();
  await expect(ui.getByLabel("一次性显示的令牌")).toHaveValue("f".repeat(64));
  await ui.getByRole("button", { name: "关闭", exact: true }).click();
  await expect(page.getByLabel("一次性显示的令牌")).toHaveCount(0);
  expect(
    await page.evaluate(() => localStorage.length + sessionStorage.length),
  ).toBe(0);
});

test("local interface metadata is encoded and ports sort numerically", async ({
  page,
}) => {
  await page.getByLabel("快速排序").selectOption("listenPort");
  await expect(page.locator("tbody tr").first()).toContainText("8080");
  await page.getByLabel("快速排序").selectOption("listenPort");
  await expect(page.locator("tbody tr").first()).toContainText("9090");
  await page.getByRole("button", { name: "网卡与路由" }).click();
  const panel = page.locator("dialog[open] details").first();
  await panel.locator("summary").click();
  await panel.getByLabel("网卡别名").fill("LAN");
  await panel.getByLabel("用途").fill("测试");
  await panel.getByText("保存别名和用途").click();
  await expect
    .poll(() => page.evaluate(() => window.sent))
    .toContain("label " + "a".repeat(32) + " 4c414e e6b58be8af95");
});
