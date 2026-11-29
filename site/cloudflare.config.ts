import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "miragegate",
    compatibilityDate: "2026-11-28",
    workersDev: true,
    observability: {
      enabled: true,
    },
  },
});
