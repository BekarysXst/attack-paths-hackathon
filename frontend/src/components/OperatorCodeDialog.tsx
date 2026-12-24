import { useId, useState } from "react";
import type { Identity } from "../hooks/useIdentity";
import { Dialog } from "./ui";

export function OperatorCodeDialog({ identity }: { identity: Identity }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const inputId = useId();
  return (
    <Dialog title="Код оператора" onClose={identity.cancelCode}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          // Другие символы браузер не передаст в заголовке запроса.
          if (!/^[\x21-\x7e]+$/.test(code.trim())) {
            setError("В коде только цифры и латинские буквы. Проверьте раскладку клавиатуры.");
            return;
          }
          setBusy(true);
          setError(null);
          void identity.submitCode(code.trim()).then((message) => {
            setBusy(false);
            setError(message);
          });
        }}
      >
        <p>
          Оператор запускает проверки, вносит сведения и ведёт раунд. Код выдаёт владелец стенда;
          браузер помнит его до закрытия вкладки.
        </p>
        <label htmlFor={inputId}>Код</label>
        <input
          id={inputId}
          className="input"
          type="password"
          autoComplete="off"
          autoFocus
          value={code}
          onChange={(e) => setCode(e.target.value)}
          aria-invalid={error !== null}
          aria-describedby={error ? `${inputId}-error` : undefined}
        />
        {error && (
          <p id={`${inputId}-error`} className="field-error" role="alert">
            {error}
          </p>
        )}
        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={busy || code.trim() === ""}>
            {busy ? "Проверяем…" : "Войти как оператор"}
          </button>
          <button type="button" className="btn" onClick={identity.cancelCode}>
            Остаться наблюдателем
          </button>
        </div>
      </form>
    </Dialog>
  );
}
