import { test, expect } from "@playwright/test";
test("规则图标与调度模式", async ({ page }) => {
  await page.addInitScript(() => {
    window.mode = "auto";
    window.__TAURI_INTERNALS__ = {
      invoke: async (cmd, args) => {
        let t = Math.floor(Date.now() / 1000);
        let rules = [
          "8080 192.168.42.2:80",
          "8554 192.168.42.2:554",
          "9000 192.168.10.5:9000",
        ].map((x, i) => {
          let [port, target] = x.split(" ");
          return (
            "127.0.0.1:" +
            port +
            " configured=" +
            target +
            " desired=" +
            target +
            " observed=" +
            target +
            " enabled=true listener_ready=true config_state=Match sampled=" +
            t +
            " error=None" +
            (i
              ? ""
              : " group=" +
                window.mode +
                " target_reachability=reachable selected=USB candidates=USB;192.168.42.2:80;a,ethernet,-,same,-;tcp;1;ok;reachable|WiFi;192.168.8.1:80;b,wifi,-,same,-;off;2;Disconnected;not_checked")
          );
        });
        return args?.words?.[0] === "snapshot"
          ? [
              "rules",
              ...rules,
              "ssh",
              "board on lab L 127.0.0.1:2222 192.168.1.10:22 listener_ready=true",
              "web off lab R 127.0.0.1:18080 127.0.0.1:80 listener_ready=false",
              "profiles",
              "lab 10.0.0.8 22 dev pin",
            ].join("\n")
          : "interfaces wifi=true sampled=" +
              t +
              "\na type=ethernet name=524e444953\nb type=wifi name=57692d4669";
      },
    };
  });
  await page.setViewportSize({ width: 1500, height: 1000 });
  await page.goto("/");
  await page.locator("[aria-expanded=false]").first().click({ timeout: 4000 });
  const mode = page.getByLabel("调度模式", { exact: true });
  await expect(mode).toHaveValue("auto");
  await expect(page.locator(".route-icons svg")).toHaveCount(19);
  await expect(page.locator("tbody")).not.toContainText(/[□◇↳]/);
  if (process.env.PREVIEW)
    await page.screenshot({ path: "PortWeave-UI.png", fullPage: true });
  for (let width of [1500, 1180, 1024]) {
    await page.setViewportSize({ width, height: 900 });
    expect(
      await page
        .locator(".mini")
        .evaluateAll((cells) =>
          cells.every((c) => c.scrollWidth <= c.clientWidth),
        ),
    ).toBe(true);
  }
  for (let m of ["hold", "lock:USB", "unexpected"]) {
    await page.evaluate((v) => (window.mode = v), m);
    await expect(mode).toHaveValue(m);
    await expect(mode.locator("option:checked")).toHaveText(
      {
        hold: "保持当前",
        "lock:USB": "锁定 USB",
        unexpected: "未知模式（unexpected）",
      }[m],
    );
  }
});
