// Живая приёмка: настоящий Chrome нажимает кнопки. Часть изменений вносится командами в терминале,
// часть кнопками на экране: система должна находить и те, и другие.
// Запуск на чистом стенде: ./scripts/reset_lab.sh && node scripts/browser/acceptance.mjs [папка для снимков]
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openPage, sleep } from './cdp.mjs';

const URL_UI = process.env.UI_URL ?? 'http://127.0.0.1:5173/';
const OUT = process.argv[2] ?? null;
const CODE = /^OPERATOR_CODE=(.*)$/m.exec(readFileSync('.env', 'utf8'))?.[1] ?? '';
const results = [];
const rounds = [];
if (OUT) mkdirSync(OUT, { recursive: true });

const page = await openPage(URL_UI);
const seen = (text, timeout = 20_000) =>
  page.waitFor(`document.body.innerText.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, {
    timeout, what: `текст «${text}»`,
  });
const shot = async (name) => { if (OUT) await page.screenshot(join(OUT, `${name}.png`)); };
const jury = (...args) => execFileSync('./scripts/jury.sh', args, { encoding: 'utf8' });
const step = async (name, run) => {
  const started = Date.now();
  try {
    const note = await run();
    results.push({ name, ok: true });
    console.log(`PASS  ${name}${note ? `: ${note}` : ''} (${((Date.now() - started) / 1000).toFixed(1)} с)`);
  } catch (error) {
    results.push({ name, ok: false });
    await shot(`fail-${results.length}`);
    console.log(`FAIL  ${name}: ${error.message}`);
  }
};
const tab = (name) => page.click(name, 'nav button, nav a, [role=tab]');
const headline = () => page.evaluate("document.querySelector('h1')?.innerText ?? ''");

// Команды в карточках плана нужны и тем, кто выполняет их в терминале.
const planCommands = () => page.evaluate(`[...document.querySelectorAll('.measures > li')].map((li) =>
  [...li.querySelectorAll('code')].map((c) => c.textContent.trim()).find((t) => t.startsWith('docker exec')))`);
const SAFE = /^docker exec lab-[a-z]+ \/usr\/local\/bin\/lab-remediate\.sh [A-Za-z0-9:+/ _-]+$/;
const weaknessButton = (name, label) => page.click(label, `[data-weakness="${name}"] button`);

// Уборка между раундами: снять незакрытый раунд и ручной ответ о temp, дождаться новых отчётов узлов.
const api = async (method, path, body) => {
  const response = await fetch(new URL(`api/v1${path}`, URL_UI), {
    method,
    headers: { 'Content-Type': 'application/json', 'X-Role': 'operator', 'X-Operator-Code': CODE },
    body: body && JSON.stringify(body),
  });
  return response.json();
};
async function cleanUp() {
  const { active_round_id: active } = await api('GET', '/lab');
  if (active) await api('POST', `/rounds/${active}/stop`, { reason: 'Приёмка: раунд не завершился' });
  const { items: facts } = await api('GET', '/facts');
  for (const fact of facts) {
    if (fact.source === 'manual' && fact.status === 'active' && fact.attributes.target_user === 'temp') {
      await api('POST', `/facts/${fact.id}/revoke`, { reason: 'Приёмка: слабость убрана', author: 'acceptance' });
    }
  }
  await sleep(2500);
}

async function juryRound(weakness, label, { confirm = null, onScreen = false, foreseen = false } = {}) {
  await step(`Раунд «${weakness}» ${label}${onScreen ? ', кнопкой' : ''}`, async () => {
    await tab('Раунд жюри');
    await page.click('Начать', '.round-side button, .intro button');
    await seen('Ждём изменения на стенде', 40_000);
    try {
      if (onScreen) {
        await shot('round-buttons');
        await weaknessButton(weakness, 'Внести');
      } else jury(weakness);
      const changedAt = Date.now();
      if (confirm) await page.click(confirm, '.attention button');
      await seen('Новый путь показан вовремя', 60_000);
      const visibleMs = Date.now() - changedAt;
      const count = await page.evaluate("document.querySelectorAll('[data-round-path-id]').length");
      if (count < 1) throw new Error('путь не нарисован');
      const server = await page.evaluate("document.querySelector('.round-side').innerText.match(/([\\d.,]+) с при лимите/)?.[1]");
      if (foreseen) await seen('Этот путь был в нашем прогнозе ещё до раунда', 10_000);
      await shot(`round-${label.replace(/\s+/g, '-')}-${weakness}`);
      rounds.push({ weakness, from: label, new_paths: count, after_change_ms: visibleMs, round_sec: server });
      if (onScreen) {
        await weaknessButton(weakness, 'Убрать');
        await page.waitFor(`[...document.querySelectorAll('[data-weakness="${weakness}"] button')].some((b) => !b.disabled && b.innerText.includes('Внести'))`, { what: 'слабость убрана' });
        const { items } = await api('GET', '/actions');
        if (items[0].kind !== 'undo' || items[0].status !== 'done') throw new Error('отмена не записана в журнал');
      }
      return `новых путей ${count}, на экране через ${(visibleMs / 1000).toFixed(1)} с после изменения, раунд ${server} с`;
    } finally {
      jury('undo', weakness);
      await cleanUp();
    }
  });
}

try {
  await step('Главный экран: 4 пути, 6 из 6 узлов', async () => {
    await seen('6 из 6');
    await seen('До базы ведут 4 пути');
    await shot('01-paths');
  });
  await step('Вход оператора', async () => {
    if (!(await api('GET', '/actions')).enabled) throw new Error('команды с экрана выключены: кнопок не будет');
    if (!(await api('GET', '/lab')).operator_code_required) {
      await page.waitFor("[...document.querySelectorAll('button')].some((b) => b.innerText.trim() === 'Оператор' && b.getAttribute('aria-pressed') === 'true')", { what: 'роль оператора без кода' });
      return 'роль открыта без кода (OPERATOR_OPEN)';
    }
    await page.click('Оператор', 'button');
    await page.fill('dialog input, [role=dialog] input', CODE);
    await page.click('Войти как оператор');
    await page.waitFor("!document.querySelector('dialog[open], [role=dialog]')", { what: 'закрытие окна кода' });
  });
  let commands = [];
  await step('План: минимальный набор и команды', async () => {
    await tab('План');
    await seen('Почему меньше 2 правок не хватит');
    commands = await planCommands();
    if (commands.includes(null) || commands.includes(undefined)) throw new Error('у правки нет команды');
    await shot('02-plan');
    if (commands.length !== 2) throw new Error(`команд ${commands.length}`);
    const odd = commands.find((command) => !SAFE.test(command));
    if (odd) throw new Error(`Команда не из каталога: ${odd}`);
    return commands.map((c) => c.split(' ').slice(2).filter((w) => !w.startsWith('/')).join(' ')).join(' + ');
  });
  await step('Очевидный план оставляет скрытый обход', async () => {
    await page.click('Отключить парольную аутентификацию', '#whatif label');
    await page.click('Отозвать административный SSH-ключ узла bak', '#whatif label');
    await seen('Останется обход', 10_000);
    await page.evaluate("document.getElementById('whatif').scrollIntoView()");
    await shot('03-bypass');
  });

  await juryRound('copy-key', 'исходный стенд');
  await juryRound('trust-key', 'исходный стенд');
  await juryRound('new-account', 'исходный стенд', { confirm: 'Пароль совпадает с dev' });

  await step('Перенос SSH на порт 2222 виден, но новым путём не назван', async () => {
    await tab('Раунд жюри');
    await page.click('Начать', '.round-side button, .intro button');
    await seen('Ждём изменения на стенде', 40_000);
    try {
      jury('ssh-port');
      await seen('2222');
      await seen('Изменение есть, нового пути до базы пока нет');
      await shot('round-ssh-port');
    } finally {
      jury('undo', 'ssh-port');
      await cleanUp();
    }
  });

  await step('Кнопка «Выполнить план» закрывает базу, экран зеленеет сам', async () => {
    await tab('Пути');
    await seen('До базы ведут 4 пути', 40_000);
    await seen('На связи 6 из 6', 20_000); // план строится по текущему состоянию, а не по прошлому
    await tab('План');
    await page.click('Выполнить план на стенде', '.run-bar button');
    await seen('Выполнить на стенде?');
    const listed = await page.evaluate("[...document.querySelectorAll('.run-list code')].map((c) => c.innerText.trim())");
    if (listed.join() !== commands.join()) throw new Error('в подтверждении другие команды');
    await shot('04-confirm');
    await page.click('Выполнить', 'dialog button[type=submit]');
    await seen('Выполнено на узлах app, bak', 30_000);
    await shot('04-journal');
    await tab('Пути');
    await seen('База закрыта в пределах проверенной модели', 60_000);
    await shot('04-closed');
    return (await headline()).trim();
  });
  await step('Сравнение «до и после»', async () => {
    await tab('До и после');
    await sleep(800);
    await shot('05-compare');
  });
  await step('«Что если»: список изменений, которые снова откроют базу', async () => {
    await tab('Что если');
    await seen('Базу снова откроют', 30_000);
    await seen('Нельзя: до базы откро');
    await shot('07-what-if');
    return (await headline()).trim();
  });
  await juryRound('copy-key', 'исправленный стенд', { onScreen: true, foreseen: true });
  await juryRound('trust-key', 'исправленный стенд', { foreseen: true });

  await step('Ключ-приманка: попытка входа поднимает тревогу', async () => {
    await tab('Что если');
    await page.click('Положить приманку', '.decoy button');
    await seen('Лежит на узле', 30_000);
    const command = await page.evaluate("document.querySelector('.decoy code').textContent.trim()");
    if (!/^docker exec -u ops lab-[a-z]+ ssh -i [\w./-]+ [\w=./ -]+ root@[\d.]+$/.test(command)) throw new Error(command);
    const triedAt = Date.now();
    try {
      execFileSync('docker', command.split(' ').slice(1), { stdio: 'ignore', timeout: 15_000 });
      throw new Error('ключ-приманка пустил на узел');
    } catch (error) {
      if (error.status !== 255) throw error;
    }
    await seen('Тревога: ключом-приманкой пытаются войти', 30_000);
    const after = ((Date.now() - triedAt) / 1000).toFixed(1);
    await tab('Пути');
    await seen('База закрыта в пределах проверенной модели', 40_000);
    await shot('08-decoy');
    await tab('Что если');
    await page.click('Убрать приманку', '.decoy button');
    await seen('Лучшее место', 30_000);
    return `тревога через ${after} с`;
  });

  await step('На новую слабость предложена одна правка, после неё база снова закрыта', async () => {
    jury('trust-key');
    try {
      await tab('Пути');
      await seen('База под угрозой', 40_000);
      await tab('План');
      await seen('Почему хватит одной правки', 40_000);
      await seen('не согласована');
      const measures = await planCommands();
      if (measures.length !== 1) throw new Error(`правок ${measures.length}`);
      await shot('06-one-measure');
      await page.click('Выполнить план на стенде', '.run-bar button');
      await seen('Согласие получено');
      if (!(await page.evaluate("document.querySelector('dialog button[type=submit]').disabled"))) {
        throw new Error('без согласия владельца кнопка доступна');
      }
      await page.click('Согласие получено', 'dialog label');
      await page.click('Выполнить', 'dialog button[type=submit]');
      await seen('Выполнено на узле bak', 30_000);
      await tab('Пути');
      await seen('База закрыта в пределах проверенной модели', 60_000);
    } finally {
      jury('undo', 'trust-key');
      await cleanUp();
    }
  });

  await step('Кнопка возвращает стенд в исходное состояние', async () => {
    await tab('План');
    await page.click('Вернуть стенд в исходное состояние', 'section button');
    await page.click('Вернуть', 'dialog .btn-primary');
    await tab('Пути');
    await seen('До базы ведут 4 пути', 60_000);
    let items;
    for (let i = 0; i < 40; i += 1) {
      ({ items } = await api('GET', '/actions'));
      if (items[0].status !== 'running') break;
      await sleep(500);
    }
    if (items[0].kind !== 'restore' || items[0].status !== 'done') throw new Error(items[0].message ?? items[0].status);
  });

  await step('Браузер не ходил наружу, ошибок в консоли нет', async () => {
    const origin = new URL(URL_UI).origin;
    const foreign = page.requests.filter((u) => !u.startsWith(origin) && !/^(data|blob|about):/.test(u));
    if (foreign.length) throw new Error(`внешние запросы: ${[...new Set(foreign)].join(', ')}`);
    // 409 при старте раунда — штатный отказ: стенд изменился после снимка, экран сам берёт свежий.
    // То же с планом: окно ждёт новую проверку и повторяет команду. Успех проверен в своём шаге.
    const refused = page.problems.filter((p) => p.includes('409') && /\/api\/v1\/(rounds|actions)$/.test(p));
    const problems = page.problems.filter((p) => !refused.includes(p));
    if (problems.length) throw new Error(problems.slice(0, 3).join(' | '));
    return `${page.requests.length} запросов, все к стенду; штатных отказов до свежей проверки: ${refused.length}`;
  });
} finally {
  await page.close();
}
if (OUT) writeFileSync(join(OUT, 'rounds.json'), `${JSON.stringify(rounds, null, 2)}\n`);
const failed = results.filter((r) => !r.ok).length;
console.log(failed ? `НЕ ПРИНЯТО: ошибок ${failed} из ${results.length}` : `ПРИНЯТО: ${results.length} из ${results.length}`);
process.exit(failed ? 1 : 0);
