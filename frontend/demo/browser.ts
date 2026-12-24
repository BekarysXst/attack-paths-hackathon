/**
 * Макет живёт в рамке sandbox="allow-scripts": хранилищ нет, формы не отправляются,
 * переходы по ссылкам может перехватить сама рамка. Здесь замены, одинаковые для любого места.
 */

class MemoryStorage implements Storage {
  private readonly items = new Map<string, string>();
  get length(): number {
    return this.items.size;
  }
  key(index: number): string | null {
    return [...this.items.keys()][index] ?? null;
  }
  getItem(key: string): string | null {
    return this.items.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.items.set(key, String(value));
  }
  removeItem(key: string): void {
    this.items.delete(key);
  }
  clear(): void {
    this.items.clear();
  }
}

/** Макет всегда начинается с чистого листа и сразу в роли оператора. Код подойдёт любой. */
function replaceStorage(): void {
  const session = new MemoryStorage();
  session.setItem("attack-paths-role", "operator");
  session.setItem("attack-paths-operator-code", "demo");
  Object.defineProperty(window, "sessionStorage", { value: session, configurable: true });
  Object.defineProperty(window, "localStorage", { value: new MemoryStorage(), configurable: true });
}

function onClick(event: MouseEvent): void {
  if (event.defaultPrevented || !(event.target instanceof Element)) {
    return;
  }
  const link = event.target.closest<HTMLAnchorElement>('a[href^="#"]');
  if (link) {
    event.preventDefault();
    window.location.hash = link.getAttribute("href") ?? "";
    return;
  }
  // Без allow-forms браузер не шлёт событие submit вовсе. Enter в поле тоже приходит сюда:
  // браузер сам нажимает кнопку отправки.
  const button = event.target.closest<HTMLButtonElement>("button");
  const form = button?.form;
  if (button && form && button.type === "submit" && !button.disabled) {
    event.preventDefault();
    if (form.noValidate || form.reportValidity()) {
      form.dispatchEvent(
        new SubmitEvent("submit", { bubbles: true, cancelable: true, submitter: button })
      );
    }
  }
}

export function prepareBrowser(): void {
  replaceStorage();
  window.addEventListener("click", onClick);
}
