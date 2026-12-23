# CLAUDE_HANDOFF.md — Полный контекст проекта для ревью, аудита и шлифовки

> **Репозиторий:** `https://github.com/BekarysXst/attack-paths.git` (ветка `main`, релиз v1.0 уже собран и работает)  
> **Твоя роль:** **Главный архитектор, оркестратор и владелец плана** (ты — основное действующее лицо проекта).  
> **Роль Antigravity (`agy` на локальном ноуте пользователя):** Твой локальный исполнитель на машине с Docker (6 контейнеров стенда + backend + frontend + Playwright). Ты вызываешь `agy` по SSH для прогона стенда, правок/тестов на месте и локальных проверок.

---

## 1. Где мы сейчас (факты без воды)

Проект **«Пути атаки в сети»** (Хакатон · Задание 3 · `SPEC.md` v1.0) уже доведён до рабочего релиза **v1.0**:
- **6-узловой учебный стенд в Docker Compose** (`ws`, `web`, `dev`, `app`, `bak`, `db`) + 3 сети (`user`, `core`, служебная `mgmt` с `ip_forward=0` и проверкой изоляции).
- **Встроенный агент на каждом узле** ([`lab/agent/agent.py`](lab/agent/agent.py)): раз в 10с шлёт обезличенный отчёт (`ss -tlnp`, `sshd -T`, `authorized_keys` с `from=`, `*.pub`, TCP-достижимость в `user`/`core`, проверка изоляции `mgmt`). Никакого `/etc/shadow` и приватных ключей.
- **2 реальные рабочие операции** ([`lab/services/`](lab/services/)):
  - `web_health`: `web:8080` → `app:8000` → `db:5432` (SQLite с 5 учебными записями).
  - `backup_verify`: `bak:9090` → дамп `db:5432` → восстановление и сверка SHA-256 в отдельной временной области.
- **Бэкенд** (Python 3.12, FastAPI, Pydantic v2, SQLite WAL с триггерами неизменяемости):
  - Конфиги: [`config/inventory.yaml`](config/inventory.yaml), [`config/weights.yaml`](config/weights.yaml), [`config/catalog.yaml`](config/catalog.yaml).
  - Контракты `/api/v1`: [`backend/contracts/`](backend/contracts/) + [`openapi_v1.json`](backend/contracts/openapi_v1.json).
  - Снимки и ручные факты: [`backend/snapshots/`](backend/snapshots/) (охват `N/6`, свежесть `30s`, версионирование и конфликты фактов).
  - Чистая логическая модель в памяти: [`backend/model/engine.py`](backend/model/engine.py) (5 классов условий, И/ИЛИ, минимальные объяснения, баллы `{1,2,3}` без двойного учёта, `db_any` vs `db_admin`).
  - Решатель минимального плана: [`backend/plans/solver.py`](backend/plans/solver.py) (`AUTO_REMEDIATE=false`, проверка на полной копии модели, таблица доказательства минимальности, отсев опасных мер).
  - HTTP API + роли `observer`/`operator` + серверный таймер раунда жюри: [`backend/api/`](backend/api/).
- **Фронтенд** (React 18, TypeScript, Vite, светлая контрастная тема под `1366×768` / `1920×1080`, 0 CDN):
  - Все 5 экранов из `SPEC.md` 7: [`PathsView.tsx`](frontend/src/views/PathsView.tsx) (SVG + таблица + план/прогноз), [`LabMapView.tsx`](frontend/src/views/LabMapView.tsx) (React Flow + слой `mgmt`), [`CompareView.tsx`](frontend/src/views/CompareView.tsx), [`FactsView.tsx`](frontend/src/views/FactsView.tsx), [`RoundView.tsx`](frontend/src/views/RoundView.tsx) (+ [`duration.ts`](frontend/src/utils/duration.ts)).
- **Текущие проверки:**
  - `./scripts/check.sh full`: 44 `pytest` + 13 `vitest` = **57 тестов**, `ruff`, `mypy`, `tsc`, `vite build`, `docker compose config` — зелёные.
  - Живой прогон [`scripts/e2e_rehearsal.py`](scripts/e2e_rehearsal.py): `T01`, `T02`, `T13`, `T14`, `T09-live` пройдены; 3 живые репетиции раунда жюри: **5 152 мс**, **6 229 мс**, **5 136 мс** (лимит ≤ 120 000 мс).

---

## 2. Какие файлы прочитать в первую очередь (в этом порядке)

1. [`SPEC.md`](SPEC.md) — единственный источник истины по требованиям и матрице приёмки `T01–T20`.
2. [`ARCH.md`](ARCH.md) — границы модулей и 5 жёстких инвариантов.
3. [`README.md`](README.md) — запуск, сброс, допущения, таблица `T01–T20`, сценарий защиты.
4. Ключевой код для глубокого аудита:
   - [`backend/model/engine.py`](backend/model/engine.py)
   - [`backend/plans/solver.py`](backend/plans/solver.py)
   - [`backend/api/routes.py`](backend/api/routes.py) и [`backend/api/report_builder.py`](backend/api/report_builder.py)
   - [`lab/agent/agent.py`](lab/agent/agent.py)
   - [`frontend/src/views/PathsView.tsx`](frontend/src/views/PathsView.tsx), [`RoundView.tsx`](frontend/src/views/RoundView.tsx), [`hooks/useLabPolling.ts`](frontend/src/hooks/useLabPolling.ts)

---

## 3. Приоритетные задачи для тебя (максимальный импакт на победу)

Не переписывай работающие части ради стиля. Сфокусируйся на **аудите, поиске уязвимостей/крайних случаев и шлифовке**:

### Задача A — Жёсткий аудит математики и модели (`backend/model/engine.py`, `backend/plans/solver.py`)
Проверь как «адвокат жюри»:
1. Нет ли случая, где `_prune_non_minimal` с `mechanism_key` ошибочно выбросит валидный альтернативный путь (нарушение T05) или пропустит дубликат/цикл (нарушение T06)?
2. Проверь edge-cases `from=` в `authorized_keys` (CIDR, маски, несколько адресов) и нестандартные порты SSH (если жюри перенесёт `sshd` на порт 2222, подхватит ли его агент `agent.py` и модель `engine.py`?).
3. Проверь доказательство минимальности в `solver.py`: корректно ли обрабатываются ситуации, когда применение меры в модели создаёт новый обходной путь, когда `max_search_evaluations` достигнут, и когда все меры ломают рабочие операции?
4. Проверь, нет ли нарушений инварианта «изменение весов не меняет факт наличия пути».

### Задача B — Аудит честности API, гонок и безопасности (`backend/api/`, `backend/snapshots/`)
1. Проверь `T15`: что будет при одновременных/опоздавших `POST /checks`, не сможет ли старый фоновый поток перезаписать `latest_snapshot_id` или сломать активный раунд?
2. Проверь `T18` (живой раунд жюри): действительно ли в `RoundView.tsx` таймер останавливается СТРОГО после отрисовки нового пути, работает ли восстановление после `F5`, что будет если жюри внесёт изменение через ручной факт или нестандартный сервис?
3. Проверь `T19` (обезличенность): нет ли утечки невалидных входных данных в логи `uvicorn`/FastAPI/SQLite/ответы?
4. Проверь «исходный сбой» из `SPEC.md` 2.2: «Если одна [рабочая операция] уже не работала в начале, записать исходный сбой. До восстановления базовой проверки нельзя подтвердить, что исправления сохранили рабочий доступ» — проверь, полностью ли это реализовано в `report_builder.py` / `routes.py`!

### Задача C — Шлифовка UI и реальная E2E-проверка в браузере
1. Проверь `PathsView.tsx`, `PathFlowSvg.tsx`, `PlanPanel.tsx`, `LabMapView.tsx`, `CompareView.tsx`, `FactsView.tsx`, `RoundView.tsx` на предмет UX-шероховатостей для проектора `1366×768` / `1920×1080` и теста понятности «5 секунд».
2. Предложи (или сделай в отдельной ветке) точечные улучшения, которые сразу повысят понятность на защите без добавления лишних фич вне v1 (`SPEC.md` 12 запрещает 7-й узел, SSH-приманки, радар, BloodHound, автоисправления).

### Задача D — «Ловушки жюри» и шпаргалка на защиту
Подготовь короткий список из 8–10 сложных вопросов/изменений, которые жюри может задать на живом раунде (например: смена порта SSH на 2222, ограничение `from=`, отключение узла, сломанный бэкап, сравнение `db_any` и `db_admin`, попытка подменить авто-факт вручную), и проверь, что наш стенд выдерживает каждое из них.

---

## 4. Как ты вызываешь Antigravity (`agy`) на ноуте пользователя

На ноуте пользователя (`user: xaosit`, репо: `/home/xaosit/Downloads/attack-paths`) установлен Antigravity CLI (`/home/xaosit/.local/bin/agy`) и запущен живой Docker-стенд.

После того как пользователь настроит SSH-алиас `laptop` (с сервера Клода → на ноут `xaosit`, например через Tailscale), ты можешь:

```bash
# 1. Синхронизировать код и прогнать проверки прямо на ноуте:
ssh laptop "cd /home/xaosit/Downloads/attack-paths && git pull && ./scripts/check.sh full"

# 2. Вызвать Antigravity в headless-режиме (новая задача с правом править файлы):
ssh laptop "cd /home/xaosit/Downloads/attack-paths && ~/.local/bin/agy -p 'Твоя инструкция' --mode auto"

# 3. Продолжить прошлую сессию оркестратора (со всем локальным контекстом):
ssh laptop "cd /home/xaosit/Downloads/attack-paths && ~/.local/bin/agy -r 9a768be2-f695-4fb6-8563-d3dd5e4ad65c -p 'Твой вопрос или задача' --mode auto"

# 4. Прогнать живой Docker-стенд и 3 репетиции раунда жюри:
ssh laptop "cd /home/xaosit/Downloads/attack-paths && ./scripts/reset_lab.sh && .venv/bin/python scripts/e2e_rehearsal.py"
```

### Протокол работы (ты — главный)
- Ты принимаешь все архитектурные решения, ревьюишь код против `SPEC.md` и раздаёшь задачи.
- Все изменения синхронизируются через `git` (`origin/main` или feature-ветки) — так оба хоста всегда видят один и тот же код без рассинхрона.
- Не добавляй фичи вне `SPEC.md` v1 (`7-й узел`, `SSH-приманки`, `радар`, `BloodHound`, `AUTO_REMEDIATE=true`).
- Перед любым коммитом в `main` обязателен зелёный `./scripts/check.sh full` на ноуте.
