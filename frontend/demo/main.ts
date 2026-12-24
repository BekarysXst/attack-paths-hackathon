/**
 * Автономный макет: настоящее приложение, а вместо сервера анализа код из server.ts.
 * Порядок важен: сначала заглушки, потом само приложение.
 */
import { prepareBrowser } from "./browser";
import { installServer, someoneTookDecoy } from "./server";
import packed from "./worlds.bin?inline";

prepareBrowser();
installServer(packed);

// Человек раскрыл команду проверки приманки: терминала в макете нет, «пробуем войти» за него.
document.addEventListener(
  "toggle",
  (event) => {
    const box = event.target;
    if (
      box instanceof HTMLDetailsElement &&
      box.open &&
      box.closest('[aria-label="Ключ-приманка"]')
    ) {
      someoneTookDecoy();
    }
  },
  true
);

void import("../src/main");
