import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/** Алфавиты, которых нет на экранах: без них файл заметно меньше. */
const SPARE_ALPHABETS = /-(vietnamese|math|symbols|greek|greek-ext|hebrew|arabic|devanagari)-/;

function dropSpareFonts(): Plugin {
  return {
    name: "demo-drop-spare-fonts",
    enforce: "pre",
    transform(code, id) {
      if (!id.includes("@fontsource") || !/\.css($|\?)/.test(id)) {
        return null;
      }
      const faces = code.split(/(?=\/\*)/).filter((face) => !SPARE_ALPHABETS.test(face.split("*/")[0]));
      return { code: faces.join(""), map: null };
    },
  };
}

/** Код и стили переезжают внутрь страницы: снаружи не остаётся ни одного файла. */
function singleFile(): Plugin {
  return {
    name: "demo-single-file",
    enforce: "post",
    generateBundle(_options, bundle) {
      const page = bundle["index.html"];
      if (page?.type !== "asset") {
        throw new Error("Нет index.html");
      }
      let styles = "";
      let script = "";
      for (const [name, item] of Object.entries(bundle)) {
        if (item === page) continue;
        if (item.type === "chunk") script += item.code;
        else if (name.endsWith(".css")) styles += String(item.source);
        else throw new Error(`Файл остался снаружи: ${name}`);
        delete bundle[name];
      }
      const html = String(page.source)
        .replace(/<script\b[^>]*\bsrc=[^>]*><\/script>/g, "")
        .replace(/<link\b[^>]*rel="(stylesheet|modulepreload)"[^>]*>/g, "");
      page.source = html
        .replace("</head>", () => `<style>${styles.replace(/<\/style/gi, "<\\/style")}</style></head>`)
        .replace("</body>", () => `<script>${script.replace(/<\/script/gi, "<\\/script")}</script></body>`);
    },
  };
}

export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  base: "./",
  publicDir: false,
  plugins: [react(), dropSpareFonts(), singleFile()],
  assetsInclude: ["**/*.bin"],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: Number.MAX_SAFE_INTEGER,
    cssCodeSplit: false,
    modulePreload: false,
    chunkSizeWarningLimit: 10_000,
    rollupOptions: { output: { format: "iife", inlineDynamicImports: true } },
  },
});
