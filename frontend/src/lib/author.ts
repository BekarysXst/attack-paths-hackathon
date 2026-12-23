const AUTHOR_KEY = "attack-paths-author";
export const DEFAULT_AUTHOR = "Оператор стенда";

/** Кто отвечает за ручные сведения. Имя помним в этом браузере, чтобы не вводить каждый раз. */
export function savedAuthor(): string {
  try {
    return window.localStorage.getItem(AUTHOR_KEY)?.trim() || DEFAULT_AUTHOR;
  } catch {
    return DEFAULT_AUTHOR;
  }
}

export function saveAuthor(name: string): void {
  try {
    window.localStorage.setItem(AUTHOR_KEY, name.trim());
  } catch {
    // Не критично: в следующий раз подставится имя по умолчанию.
  }
}
