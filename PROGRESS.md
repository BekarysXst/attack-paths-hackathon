# PROGRESS.md — Текущее состояние проекта

- **Дата обновления:** 2026-12-23
- **Текущий этап:** Этап 0 (Сверка проекта, фиксация ТЗ v1.0, настройка Git/GitHub и проверок)
- **Последний рабочий коммит:** инициализация (Этап 0)

## Инвентаризация репозитория (по разделу 0 SPEC.md)
- **Готово и проверено:**
  - `SPEC.md` (актуальная редакция v1.0 от 23.12.2026).
  - `ARCH.md`, `TASKS.md`, `PROGRESS.md`, `.gitignore`, `scripts/check.sh`.
  - Архив дип-ресерчей (`research/`, `DEEP_RESEARCH_2026.md`).
- **Есть, но не проверено / справочное:**
  - `prototypes/*.html` — ранние макеты (не входят в релиз, заменены требованиями раздела 7 `SPEC.md`).
- **Отсутствует (следующие шаги):**
  - `config/` (`inventory.yaml`, `weights.yaml`, `catalog.yaml`)
  - `backend/` (`contracts`, `snapshots`, `model`, `plans`, `api`)
  - `lab/` + `docker-compose.yml`
  - `frontend/`
  - `tests/` (матрица `T01–T20`)

## Как проверить прямо сейчас
```bash
./scripts/check.sh fast
```

## Текущий блокер
- Нет блокеров.

## Следующий шаг
- **T0.4:** создать `config/inventory.yaml`, `config/weights.yaml`, `config/catalog.yaml` и закрепить Pydantic-контракты `/api/v1` в `backend/contracts/`.
