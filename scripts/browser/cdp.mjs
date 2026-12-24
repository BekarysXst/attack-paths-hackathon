// Minimal Chrome DevTools client over --remote-debugging-pipe: real browser checks without extra packages.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CHROME = process.env.CHROME_BIN ?? 'google-chrome-stable';
// Как у зрителя: сцену рисует видеокарта. NO_GPU=1 проверяет машину без неё.
const GPU = process.env.NO_GPU
  ? ['--disable-gpu']
  : ['--enable-gpu', '--ignore-gpu-blocklist', '--use-angle=gl-egl'];
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function openPage(url, { width = 1366, height = 768 } = {}) {
  const profile = mkdtempSync(join(tmpdir(), 'ap-browser-'));
  const chrome = spawn(
    CHROME,
    ['--headless=new', '--remote-debugging-pipe', '--no-first-run', ...GPU,
      '--hide-scrollbars', `--user-data-dir=${profile}`, `--window-size=${width},${height}`],
    { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] },
  );
  const [, , , input, output] = chrome.stdio;
  const waiting = new Map();
  const problems = [];
  const requests = [];
  const frames = [];
  let nextId = 0;
  let buffer = '';

  output.on('data', (chunk) => {
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\0')) >= 0) {
      const message = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      if (message.id) {
        const { resolve, reject } = waiting.get(message.id);
        waiting.delete(message.id);
        if (message.error) reject(new Error(message.error.message));
        else resolve(message.result);
      } else if (message.method === 'Runtime.exceptionThrown') {
        problems.push(message.params.exceptionDetails.exception?.description ?? 'exception');
      } else if (message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') {
        problems.push(message.params.args.map((a) => a.value ?? a.description).join(' '));
      } else if (message.method === 'Log.entryAdded' && message.params.entry.level === 'error') {
        problems.push(`${message.params.entry.text} ${message.params.entry.url ?? ''}`);
      } else if (message.method === 'Network.requestWillBeSent') {
        requests.push(message.params.request.url);
      } else if (message.method === 'Target.attachedToTarget' && message.sessionId) {
        void openFrame(message.params);
      }
    }
  });

  const raw = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++nextId;
      waiting.set(id, { resolve, reject });
      input.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });

  const DOMAINS = ['Page.enable', 'Runtime.enable', 'Network.enable', 'Log.enable'];
  // Рамка sandbox живёт в своём процессе: подключаемся до её первого запроса.
  const openFrame = async ({ sessionId: id, targetInfo }) => {
    await Promise.all(DOMAINS.map((method) => raw(method, {}, id).catch(() => {})));
    await raw('Runtime.runIfWaitingForDebugger', {}, id);
    if (targetInfo.type === 'iframe') frames.push(id);
  };

  const { targetId } = await raw('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await raw('Target.attachToTarget', { targetId, flatten: true });
  const send = (method, params) => raw(method, params, sessionId);
  await Promise.all(DOMAINS.map((method) => send(method)));
  await send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url });

  // Одни и те же действия для страницы и для рамки во весь экран.
  const driver = (target) => {
    const evaluate = async (expression) => {
      const { result, exceptionDetails } = await raw('Runtime.evaluate', {
        expression, returnByValue: true, awaitPromise: true,
      }, target);
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? expression);
      return result.value;
    };
    const waitFor = async (expression, { timeout = 20_000, what = expression } = {}) => {
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline) {
        const value = await evaluate(expression).catch(() => null);
        if (value) return value;
        await sleep(100);
      }
      throw new Error(`Не дождались за ${timeout} мс: ${what}`);
    };
    const FIND = `(text, sel) => [...document.querySelectorAll(sel)].find((el) =>
      el.offsetParent !== null && !el.disabled &&
      (el.innerText || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').includes(text))`;
    // Real mouse click in the middle of a visible control found by its text.
    const click = async (text, selector = 'button, [role=tab], a, summary, label') => {
      const args = `${JSON.stringify(text)}, ${JSON.stringify(selector)}`;
      const locate = () => waitFor(
        `(() => { const el = (${FIND})(${args}); if (!el) return null; el.scrollIntoView({ block: 'center' });
          const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`,
        { what: `кнопка «${text}»` },
      );
      // A panel above may still be loading and push the button away: click when it stands still.
      let point = await locate();
      for (let i = 0; i < 20; i += 1) {
        await sleep(100);
        const next = await locate();
        const still = Math.abs(next.x - point.x) < 1 && Math.abs(next.y - point.y) < 1;
        point = next;
        if (still) break;
      }
      for (const type of ['mousePressed', 'mouseReleased']) {
        await send('Input.dispatchMouseEvent', { type, ...point, button: 'left', clickCount: 1 });
      }
    };
    const fill = async (selector, value) => {
      await waitFor(`!!document.querySelector(${JSON.stringify(selector)})`);
      await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
      await send('Input.insertText', { text: value });
    };
    const text = () => evaluate('document.body.innerText');
    return { evaluate, waitFor, click, fill, text };
  };
  const page = driver(sessionId);
  const frame = async () => {
    for (let i = 0; i < 100 && frames.length === 0; i += 1) await sleep(100);
    if (frames.length === 0) throw new Error('Рамка не открылась');
    return driver(frames[0]);
  };
  const screenshot = async (path) => {
    const { data } = await send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(path, Buffer.from(data, 'base64'));
  };
  const close = async () => {
    await raw('Browser.close').catch(() => {});
    await sleep(300);
    chrome.kill();
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  };
  return { send, ...page, frame, screenshot, close, problems, requests };
}
