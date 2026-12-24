#!/usr/bin/env bash
# Готовые слабости для живого раунда. Повторяют ручные действия жюри на узлах стенда.
# Модель о слабости не предупреждают: изменение находят агенты узлов.
set -euo pipefail

LAB_PREFIX="${LAB_PREFIX:-lab-}"
WEAKNESSES=(copy-key trust-key new-account ssh-port from-limit open-key-web)

usage() {
  cat <<'EOT'
Использование:
  scripts/jury.sh list             Список слабостей
  scripts/jury.sh <слабость>       Внести слабость
  scripts/jury.sh undo <слабость>  Убрать одну слабость
  scripts/jury.sh undo all         Убрать все слабости
EOT
}

# on NODE ACTION NAME ARGS...: выполняет узловую часть слабости внутри контейнера.
on() {
  local node="$1"
  shift
  docker exec "${LAB_PREFIX}${node}" /usr/local/bin/lab-weakness.sh "$@"
}

apply_copy_key() {
  local pub
  pub="$(on dev apply copy-key-source)"
  # shellcheck disable=SC2086  # три слова открытого ключа передаются тремя аргументами
  on bak apply copy-key-target $pub
  echo "На dev скопирован закрытый ключ, которому доверяет ops на bak: система должна показать новый путь через dev и bak к db."
}

undo_copy_key() {
  on bak undo copy-key-target
  on dev undo copy-key-source
}

apply_trust_key() {
  on bak apply trust-key
  echo "Ключ рабочего места ws добавлен ops на bak: система должна показать новый путь ws -> bak -> db."
}

undo_trust_key() { on bak undo trust-key; }

apply_new_account() {
  on bak apply new-account
  echo "На bak создана учётная запись temp и включён вход по паролю: система должна показать новую запись. Если вход по паролю был закрыт мерой, путь через уже известное совпадение паролей ops откроется сразу. Совпадение пароля самой temp подтверждает человек кнопкой на экране: пароли система не читает."
}

undo_new_account() { on bak undo new-account; }

apply_ssh_port() {
  on app apply ssh-port
  echo "SSH на app перенесён на порт 2222: пути через SSH на app должны остаться и показать порт 2222."
}

undo_ssh_port() { on app undo ssh-port; }

apply_from_limit() {
  if [[ "$(on app apply from-limit)" != "changed" ]]; then
    echo "Ключа ws на app нет (отозван мерой), ограничивать нечего: система не должна показать изменений."
    return 0
  fi
  echo "Ключ ws на app принимается только с адреса 172.29.0.11: прямой вход ws -> app должен остаться, а применение этого ключа с других узлов система показывать не должна."
}

undo_from_limit() { on app undo from-limit; }

apply_open_key_web() {
  on web apply open-key-web
  echo "На web запущен SSH с доверием к ключу ws: система должна показать новую службу, новый ключ и подтверждённый вход ws -> web без имитации уязвимости."
}

undo_open_key_web() { on web undo open-key-web; }

list_weaknesses() {
  cat <<'EOT'
copy-key      Закрытый ключ от ops@bak скопирован на dev
trust-key     Ключ ws добавлен ops на bak
new-account   Новая учётная запись temp и вход по паролю на bak
ssh-port      SSH на app перенесён на порт 2222
from-limit    Ключ ws на app принимается только с адреса ws
open-key-web  На web запущен SSH с доверием к ключу ws
EOT
}

known() {
  local item
  for item in "${WEAKNESSES[@]}"; do [[ "$item" == "$1" ]] && return 0; done
  echo "Неизвестная слабость: $1" >&2
  usage >&2
  return 1
}

main() {
  case "${1:-}" in
    list) list_weaknesses ;;
    "" | -h | --help | help) usage ;;
    undo)
      local target="${2:-}" item
      if [[ "$target" == "all" ]]; then
        local failed=()
        for item in "${WEAKNESSES[@]}"; do
          bash "${BASH_SOURCE[0]}" undo "$item" >/dev/null || failed+=("$item")
        done
        if ((${#failed[@]})); then
          echo "Не удалось убрать: ${failed[*]}. Проверьте, что узлы запущены, или выполните scripts/reset_lab.sh" >&2
          return 1
        fi
        echo "Все слабости убраны: система должна вернуться к состоянию до изменений жюри."
        return 0
      fi
      known "$target"
      "undo_${target//-/_}"
      echo "Слабость $target убрана: связанные с ней изменения должны исчезнуть с экрана."
      ;;
    *)
      known "$1"
      "apply_${1//-/_}"
      ;;
  esac
}

main "$@"
