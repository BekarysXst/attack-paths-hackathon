// Проверка макета настоящими кликами: файл лежит в рамке sandbox="allow-scripts", как у заказчика.
// node frontend/demo/check.mjs [папка для снимков]
import { mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openPage, sleep } from '../../scripts/browser/cdp.mjs';

const OUT = process.argv[2] ?? '/tmp/ap-n';
const PORT = Number(process.env.PORT ?? 8600);
const FILE = fileURLToPath(new URL('dist/index.html', import.meta.url));
mkdirSync(OUT, { recursive: true });
const wrapper = `<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,"><style>body{margin:0}iframe{border:0;width:100vw;height:100vh;display:block}</style><iframe sandbox="allow-scripts" src="/demo"></iframe>`;
const srcdoc = wrapper.replace(' src="/demo"', '') + `<script>fetch('/demo').then((r) => r.text()).then((t) => { document.querySelector('iframe').srcdoc = t; })</script>`;
const server = createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(req.url === '/demo' ? readFileSync(FILE) : req.url === '/srcdoc' ? srcdoc : wrapper);
}).listen(PORT, '127.0.0.1');

const page = await openPage(`http://127.0.0.1:${PORT}/`, { width: 1440, height: 900 });
// Рамка без allow-same-origin живёт в отдельном процессе: подключаемся к ней и смотрим её запросы.
const frame = await page.frame();
let failed = 0;
const wait = (text, timeout = 15000) =>
  frame.waitFor(`document.body.innerText.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, { timeout, what: `текст «${text}»` });
const gone = (text) => frame.waitFor(`!document.body.innerText.includes(${JSON.stringify(text)})`, { what: `ушёл текст «${text}»` });
const tab = (name) => frame.click(name, 'nav a, nav button, [role=tab]');
const shot = (name) => page.screenshot(join(OUT, `${name}.png`));
const step = async (name, run) => {
  try {
    const note = await run();
    console.log(`PASS  ${name}${note ? `: ${note}` : ''}`);
  } catch (error) {
    failed += 1;
    await shot(`fail-${failed}`);
    console.log(`FAIL  ${name}: ${error.message}`);
  }
};
const weakness = (id, label) => frame.click(label, `[data-weakness="${id}"] button`);
const uncheck = (index) => frame.click('', `#whatif label.check:nth-of-type(${index})`);
const summary = (text) => frame.click(text, 'header summary');

try {
await step('Старт: три пути, оператор, все узлы на связи', async () => {
  await wait('3 пути');
  await wait('6 из 6');
  await sleep(2500);
  await shot('01-paths');
  return frame.evaluate("document.querySelector('header')?.innerText.replace(/\\s+/g, ' ')");
});
await step('Роль: наблюдатель и вход с любым кодом', async () => {
  await frame.click('Просмотр', '[aria-label="Роль"] button');
  await frame.click('Оператор', '[aria-label="Роль"] button');
  await frame.fill('dialog input', 'любой');
  await frame.click('Войти как оператор');
  await frame.waitFor(`!document.querySelector('dialog') && document.querySelector('[aria-label="Роль"] [aria-pressed=true]')?.innerText === 'Оператор'`);
});
await step('План: другой набор правок', async () => {
  await tab('План');
  await wait('Выполнить план на стенде');
  await sleep(1500);
  await shot('02-plan');
  await uncheck(3);
  await wait('Останется');
  await sleep(800);
  const title = await frame.evaluate("document.querySelector('.whatif-result .notice, .whatif-result [class*=notice]')?.innerText ?? ''");
  await shot('03-preview');
  await frame.click('Вернуть рекомендованный');
  return title.replace(/\s+/g, ' ');
});
await step('План выполняется, экран зеленеет', async () => {
  await frame.click('Выполнить план на стенде');
  await sleep(400);
  await shot('04-confirm');
  await frame.click('Выполнить', 'dialog button[type=submit]');
  await wait('Выполняется');
  await shot('05-running');
  await wait('Исправлять нечего');
  await wait('Выполнено на');
  await sleep(1500);
  await shot('06-done');
  await tab('Пути');
  await wait('не найдено');
  await sleep(1500);
  await shot('07-green');
});
await step('Отмена плана и повтор', async () => {
  await tab('План');
  await frame.click('Отменить', '.journal button');
  await wait('Базу закроют 2 правки');
  await frame.click('Выполнить план на стенде');
  await frame.click('Выполнить', 'dialog button[type=submit]');
  await wait('Исправлять нечего');
});
await step('До и после', async () => {
  await tab('До и после');
  await sleep(2500);
  await shot('08-compare');
  return frame.evaluate("document.querySelector('h1')?.innerText");
});
await step('Что если и приманка', async () => {
  await tab('Что если');
  await wait('Можно ли это сделать?');
  await sleep(1500);
  await shot('09-whatif');
  await frame.click('', '.danger-item:last-child');
  await frame.click('Положить приманку');
  await wait('Лежит на узле');
  await shot('10-decoy');
  await frame.click('Проверить', 'summary');
  await wait('Тревога', 12000);
  await sleep(500);
  await shot('11-alarm');
  await frame.click('Понятно');
  await frame.click('Убрать приманку');
  await wait('Лучшее место');
});
await step('Раунд жюри: слабость кнопкой', async () => {
  await tab('Раунд жюри');
  await frame.click('Начать раунд');
  await wait('Ждём изменения на стенде');
  await sleep(1500);
  await shot('12-round');
  await weakness('copy-key', 'Внести');
  await wait('Новый путь показан вовремя');
  await sleep(1500);
  await shot('13-round-found');
  return frame.evaluate("document.querySelector('.round-side')?.innerText.replace(/\\s+/g, ' ')");
});
await step('Раунд жюри: убрать, остановить новый', async () => {
  await weakness('copy-key', 'Убрать');
  await frame.waitFor(`document.querySelector('[data-weakness="copy-key"] button')?.innerText.includes('Внести')`);
  await sleep(3500);
  await frame.click('Начать новый раунд');
  await wait('Ждём изменения на стенде', 20000);
  await weakness('ssh-port', 'Внести');
  await wait('нового пути до базы пока нет');
  await shot('14-round-nopath');
  await wait('Проверено: новых путей нет', 25000);
  await shot('15-round-checked');
  await frame.click('Закончить раунд с этим итогом');
  await wait('Изменение проверено: новых путей до цели нет');
  await shot('16-round-ended');
});
await step('Возврат в исходное состояние', async () => {
  await weakness('ssh-port', 'Убрать');
  await sleep(4500);
  await tab('План');
  await frame.click('Вернуть стенд в исходное состояние');
  await frame.click('Вернуть', 'dialog button');
  await sleep(5000);
  await tab('Пути');
  await wait('3 пути');
  await shot('15-restored');
});
await step('Новая учётная запись и сведение человека', async () => {
  await tab('Раунд жюри');
  await weakness('new-account', 'Внести');
  await sleep(5000);
  await tab('Пути');
  await sleep(1500);
  await shot('16-account');
});
await step('Факты и карта', async () => {
  await tab('Факты');
  await sleep(1200);
  await shot('17-facts');
  await frame.click('Отозвать', 'button');
  await sleep(800);
  await shot('17-revoke');
  await frame.fill('main form input', 'Доступ больше не нужен');
  await frame.click('Отозвать', 'form button[type=submit]');
  await wait('отозван');
  await tab('Карта стенда');
  await sleep(1000);
  await shot('18-map');
});
await step('Проверить заново', async () => {
  await tab('Пути');
  await summary('');
  await frame.click('Проверить сейчас');
  await sleep(1000);
  await shot('19-check');
  await frame.waitFor("!document.querySelector('header .spin')");
});
await step('Другая цель: права администратора базы', async () => {
  await frame.evaluate(`(() => { const list = document.querySelector('.goal select');
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(list, 'db_admin');
    list.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await sleep(6000);
  await shot('20-admin');
  return frame.evaluate("document.querySelector('h1')?.innerText.replace(/\\s+/g, ' ')");
});
} finally {
const outside = page.requests.filter((u) => !u.startsWith(`http://127.0.0.1:${PORT}/`) && !/^(data|blob|about):/.test(u));
console.log(`Ошибок в консоли: ${page.problems.length}`, page.problems.slice(0, 5));
console.log(`Внешних запросов: ${outside.length}`, outside.slice(0, 5),);
if (page.problems.length || outside.length) failed += 1;
await page.close();
// Вторая частая рамка: страница передана текстом через srcdoc.
const inline = await openPage(`http://127.0.0.1:${PORT}/srcdoc`, { width: 1440, height: 900 });
await step('Рамка srcdoc: вкладки переключаются', async () => {
  const inner = await inline.frame();
  await inner.click('План', 'nav a');
  await inner.waitFor(`document.body.innerText.includes('Выполнить план на стенде')`);
  if (inline.problems.length) throw new Error(inline.problems.join('; '));
});
await inline.close();
server.close();
}
process.exit(failed ? 1 : 0);
