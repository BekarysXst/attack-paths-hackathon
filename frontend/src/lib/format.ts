export function plural(n: number, one: string, few: string, many: string): string {
  const abs = Math.abs(n);
  const mod10 = abs % 10;
  const mod100 = abs % 100;
  if (mod10 === 1 && mod100 !== 11) {
    return one;
  }
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) {
    return few;
  }
  return many;
}

export function countOf(n: number, one: string, few: string, many: string): string {
  return `${n} ${plural(n, one, few, many)}`;
}

export function formatTime(iso: string | null | undefined): string {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  if (!Number.isFinite(ms)) {
    return "время неизвестно";
  }
  return new Date(ms).toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatDateTime(iso: string | null | undefined): string {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  if (!Number.isFinite(ms)) {
    return "время неизвестно";
  }
  return `${new Date(ms).toLocaleDateString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
  })} ${formatTime(iso)}`;
}

/** «12 с», «3 мин 05 с», «2 ч 10 мин». */
export function formatSpan(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  if (total < 60) {
    return `${total} с`;
  }
  const minutes = Math.floor(total / 60);
  if (minutes < 60) {
    return `${minutes} мин ${String(total % 60).padStart(2, "0")} с`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 48) {
    return `${hours} ч ${minutes % 60} мин`;
  }
  return `${Math.floor(hours / 24)} дн`;
}

/** Отпечатки ключей целиком на экране не читают: оставляем начало. Стрелки приводим к одному виду. */
export function shortenIds(text: string): string {
  return text
    .replace(/SHA256:([A-Za-z0-9+/=]{6})[A-Za-z0-9+/=]+/g, "SHA256:$1…")
    .replace(/\s*<->\s*/g, " ↔ ")
    .replace(/\s*->\s*/g, " → ");
}

/** «1», «1 и 2», «1, 2 и 5». */
export function joinNumbers(numbers: number[]): string {
  const head = numbers.slice(0, -1);
  const last = numbers[numbers.length - 1];
  return head.length > 0 ? `${head.join(", ")} и ${last}` : String(last ?? "");
}
