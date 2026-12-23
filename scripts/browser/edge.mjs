// Живая проверка «плохих» состояний: молчащий узел, сломанный сервис, лишний путь не объявляется закрытым.
// Запуск на чистом стенде: ./scripts/reset_lab.sh && node scripts/browser/edge.mjs [папка для снимков]
import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { openPage } from './cdp.mjs';

const OUT = process.argv[2] ?? null;
if (OUT) mkdirSync(OUT, { recursive: true });
const page = await openPage(process.env.UI_URL ?? 'http://127.0.0.1:5173/');
const docker = (...args) => execFileSync('docker', args, { stdio: 'pipe' });
const remediate = (node, command) => docker('exec', `lab-${node}`, '/usr/local/bin/lab-remediate.sh', command);
const seen = (text, timeout = 60_000) =>
  page.waitFor(`document.body.innerText.replace(/\\s+/g, ' ').includes(${JSON.stringify(text)})`, {
    timeout, what: `текст «${text}»`,
  });
let failed = 0;
const step = async (name, run) => {
  const started = Date.now();
  let verdict = 'PASS';
  let note = '';
  try {
    note = (await run()) ?? '';
  } catch (error) {
    verdict = 'FAIL';
    note = error.message;
    failed += 1;
  }
  if (OUT) await page.screenshot(join(OUT, `edge-${name.split(' ')[0]}.png`));
  console.log(`${verdict}  ${name}${note && `: ${note}`} (${((Date.now() - started) / 1000).toFixed(1)} с)`);
};
const headline = () => page.evaluate("document.querySelector('h1').innerText");
const GREEN = 'База закрыта в пределах проверенной модели';

try {
  await step('T0 стенд закрыт по плану', async () => {
    remediate('app', 'restrict-ssh-user');
    remediate('bak', 'disable-ssh-password-auth');
    await seen(GREEN);
  });
  await step('T14 резервное копирование сломано: план не считается успешным', async () => {
    docker('exec', 'lab-db', 'pkill', '-STOP', '-f', '/opt/lab-services/');
    try {
      await seen('Пути закрыты, но сломан рабочий сервис');
      return await headline();
    } finally {
      docker('exec', 'lab-db', 'pkill', '-CONT', '-f', '/opt/lab-services/');
    }
  });
  await step('T14b сервис ожил: итог вернулся сам', () => seen(GREEN));
  await step('T09 узел dev замолчал: успешный итог снят', async () => {
    docker('pause', 'lab-dev');
    try {
      await seen('5 из 6');
      await page.waitFor(`!document.body.innerText.includes(${JSON.stringify(GREEN)})`, { what: 'снятие зелёного итога' });
      return await headline();
    } finally {
      docker('unpause', 'lab-dev');
    }
  });
  await step('T09b узел вернулся: итог вернулся сам', () => seen(GREEN));
} finally {
  await page.close();
}
console.log(failed ? `НЕ ПРИНЯТО: ошибок ${failed}` : 'ПРИНЯТО');
process.exit(failed ? 1 : 0);
