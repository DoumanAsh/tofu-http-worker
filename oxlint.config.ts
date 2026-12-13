import cloudflare from "@cloudflare/oxlint-config";
import { defineConfig } from "oxlint";

export default defineConfig({
    extends: [cloudflare],
    options: {
        typeAware: true,
        typeCheck: true,
    },
    ignorePatterns: cloudflare.ignorePatterns,
});
