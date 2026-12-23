import { AlertTriangle, Check, CheckCircle2, Copy, Info, X, XCircle } from "lucide-react";
import { ReactNode, useEffect, useId, useRef, useState } from "react";

export type Tone = "ok" | "warn" | "danger" | "neutral" | "accent";

export function ToneIcon({ tone, size = 18 }: { tone: Tone; size?: number }) {
  const props = { size, "aria-hidden": true, className: `tone-icon tone-icon-${tone}` } as const;
  switch (tone) {
    case "ok":
      return <CheckCircle2 {...props} />;
    case "warn":
      return <AlertTriangle {...props} />;
    case "danger":
      return <XCircle {...props} />;
    default:
      return <Info {...props} />;
  }
}

export function Tag({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`tag tag-${tone}`}>{children}</span>;
}

export function SourceTag({
  source,
  simulation = false,
}: {
  source: "auto" | "manual" | "mixed";
  simulation?: boolean;
}) {
  return (
    <>
      {source === "auto" && <Tag>собрано автоматически</Tag>}
      {source === "manual" && <Tag tone="accent">введено человеком</Tag>}
      {source === "mixed" && <Tag tone="accent">автоматически и человеком</Tag>}
      {simulation && <Tag tone="warn">имитация</Tag>}
    </>
  );
}

interface NoticeProps {
  tone: Tone;
  title: ReactNode;
  children?: ReactNode;
  actions?: ReactNode;
  onClose?: () => void;
  /** alert — перебить чтение с экрана, status — дождаться паузы. */
  live?: "alert" | "status";
}

export function Notice({ tone, title, children, actions, onClose, live }: NoticeProps) {
  return (
    <div className={`notice notice-${tone}`} role={live}>
      <ToneIcon tone={tone} size={20} />
      <div className="notice-text">
        <strong>{title}</strong>
        {children && <div>{children}</div>}
      </div>
      {actions && <div className="notice-actions">{actions}</div>}
      {onClose && (
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Скрыть сообщение">
          <X size={18} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

interface DialogProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}

/** Родной <dialog>: фокус внутри, Esc закрывает, фон недоступен. */
export function Dialog({ title, onClose, children, wide = false }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }, []);
  return (
    <dialog
      ref={ref}
      className={wide ? "dialog dialog-wide" : "dialog"}
      aria-labelledby={titleId}
      onClose={onClose}
      onMouseDown={(e) => {
        if (e.target === ref.current) {
          ref.current?.close();
        }
      }}
    >
      <div className="dialog-inner">
        <header className="dialog-head">
          <h2 id={titleId}>{title}</h2>
          <button
            type="button"
            className="icon-btn"
            onClick={() => ref.current?.close()}
            aria-label="Закрыть"
          >
            <X size={20} aria-hidden="true" />
          </button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

/** Стенд открыт по http без TLS: там navigator.clipboard недоступен, нужен запасной способ. */
async function copyText(text: string): Promise<boolean> {
  try {
    if (window.isSecureContext && navigator.clipboard) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Пробуем старый способ ниже.
  }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  const ok = document.execCommand("copy");
  area.remove();
  return ok;
}

export function Command({ label, text }: { label: string; text: string }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") {
      return undefined;
    }
    const timer = window.setTimeout(() => setState("idle"), 2500);
    return () => window.clearTimeout(timer);
  }, [state]);
  return (
    <div className="command">
      <code>{text}</code>
      <button
        type="button"
        className="btn"
        aria-label={`Скопировать: ${label}`}
        onClick={() => void copyText(text).then((ok) => setState(ok ? "done" : "failed"))}
      >
        {state === "done" ? (
          <Check size={16} aria-hidden="true" />
        ) : (
          <Copy size={16} aria-hidden="true" />
        )}
        <span aria-live="polite">
          {state === "done" ? "Скопировано" : state === "failed" ? "Выделите вручную" : "Копировать"}
        </span>
      </button>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h2>{title}</h2>
      {children}
    </div>
  );
}
