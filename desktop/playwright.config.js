import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./e2e",
  outputDir: "./target/browser",
  use: {
    baseURL: "http://127.0.0.1:4191",
    launchOptions: { executablePath: process.env.PW_BROWSER },
  },
  webServer: {
    command:
      "npm exec vite -- preview --host 127.0.0.1 --port 4191 --strictPort",
    url: "http://127.0.0.1:4191",
  },
});
