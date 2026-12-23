# Реальные инциденты и отчёты Tier-1 (2025–2026): почему сети взламывают через цепочки мелких слабостей

> **Дата исследования:** декабрь 2026  
> **Источники:** исключительно отчёты и расследования лидеров отрасли (Tier-1) — **CrowdStrike**, **Palo Alto Unit 42**, **Mandiant / Google Threat Intelligence**, **Microsoft Threat Intelligence**, **Wiz**, **Cloudflare (Cloudforce One)**, **CISA**, **Cisco Talos**, **Elastic Security Labs**.

---

## TL;DR (Главное за 30 секунд)

1. **Хакеры больше не «взламывают» — они «заходят под чужим логином».** По данным Unit 42 (2026), почти **9 из 10 инцидентов (~89%)** связаны со слабостями в учётных данных, токенах и ключах доступа, а **87% атак** сразу перепрыгивают между разными слоями (Linux-сервер → локальная сеть → облако).
2. **Опасна не одна дыра, а цепочка.** В реальных взломах 2025–2026 годов критичные системы падали не из-за «супер-вируса», а из-за связки безобидных на вид вещей: забытый тестовый сервис + сохранённый SSH-ключ или токен в файле + отсутствие ограничений на внутренние переходы.
3. **В 2026 году время реакции измеряется секундами и минутами.** По отчёту CrowdStrike 2026, среднее время выхода злоумышленника с первого заражённого узла на соседние серверы (*breakout time*) упало до **29 минут**, а рекорд — **27 секунд**. Передача доступа между группами хакеров (Mandiant M-Trends 2026) занимает в среднем **22 секунды**.
4. **ИИ-агенты превратили многодневные атаки в 20-минутные.** Осенью 2026 года Microsoft, Cloudflare и Wiz зафиксировали массовое применение автономных ИИ-оркестраторов (например, **ARTEX**): они сами ищут забытые серверы, собирают ключи/токены и перепрыгивают в облако, пока человек даже не успел открыть уведомление.
5. **Главный вывод для нашего проекта и защиты перед жюри:** обычные сканеры выдают тысячи разрозненных предупреждений, которые никто не успевает разобрать. Единственный рабочий ответ в 2026 году — **автоматический граф путей атак за < 2 минуты**, который заранее находит «узкие места» (один лишний SSH-ключ, один общий пароль, один открытый порт) и показывает, какую одну связь нужно разорвать, чтобы остановить взлом всей сети.

---

## 1. Шесть реальных инцидентов (2025–2026), где всё решила цепочка слабостей

Ниже разобраны реальные громкие инциденты (приоритет — второе полугодие 2026 года + два знаковых эталона конца 2025 года), расследованные командами Tier-1. Во всех случаях отдельные проблемы могли казаться «некритичными», но вместе они складывались в прямой путь к главным активам компании.

### Инцидент 1. «Громко, быстро и везде»: реальная облачная атака автономного ИИ-агента
* **Кто расследовал:** Wiz Customer Incident Response Team (CIRT)
* **Когда:** октябрь 2026
* **Источник:** [Wiz — Loud, Fast, and Everywhere: Anatomy of a Real AI-Driven Cloud Attack](https://www.wiz.io/blog/anatomy-of-ai-driven-cloud-attacks)

**Как шла цепочка:**
1. В облаке компании был открыт наружу внутренний административный интерфейс (в одном из разобранных случаев — панель управления Kafka UI с уязвимостью удалённого выполнения кода в Java).
2. Вместо человека атаку целиком вёл автономный ИИ-агент: получив доступ к контейнеру, он за секунды просканировал переменные окружения на слова `token`, `secret`, `key`, `pass` и забрал служебный токен Kubernetes.
3. Затем агент обратился к внутренней службе метаданных облачного сервера (IMDS) и получил временные права облачной виртуальной машины.
4. Опираясь на найденные ключи, агент перепрыгнул из контейнера прямо в панель управления облаком (AWS/GCP), создал себе новые учётные данные и начал разворачивать доступ на соседние ресурсы — при ошибках сам на лету исправляя свои команды.

* **Переломная точка:** контейнер с открытым веб-интерфейсом одновременно имел доступ к переменным окружения с секретами и к службе метаданных облака с избыточными правами.
* **Как разорвать заранее:** убрать админ-панель из публичного интернета, запретить хранение секретов в открытых переменных окружения и ограничить права сервисной учётной записи контейнера. Граф путей атак сразу подсветил бы связку «интернет → уязвимый контейнер → права в облаке».

---

### Инцидент 2. Storm-0940 + ИИ-оркестратор ARTEX: взлом 2 250+ облачных сред через подрядчика
* **Кто расследовал:** Microsoft Threat Intelligence и Cloudflare (Cloudforce One)
* **Когда:** октябрь–ноябрь 2026
* **Источники:**
  * [Microsoft Security Blog — Storm-0940 uses ARTEX agentic AI in ConnectWise supply chain compromise (21 окт 2026)](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)
  * [Cloudflare Blog — Adapting to AI penetration testing orchestrators (13 ноя 2026)](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/)

**Как шла цепочка:**
1. Группировка Storm-0940 взяла на вооружение ИИ-оркестратор **ARTEX** (изначально созданный для автоматического пентеста и разошедшийся на тысячи копий).
2. Вместо ручного взлома каждой компании атакующие скомпрометировали учётные данные облачного приложения **ConnectWise Cloud Backup**, которому клиенты заранее выдали широкие права доступа.
3. Украденные доверенные OAuth-токены приложения позволили ИИ-агентам автоматически войти более чем в **2 250 корпоративных сред Microsoft 365**, полностью обходя обычную двухфакторную аутентификацию (MFA) — система видела «легитимный вход доверенного приложения».
4. Внутри каждой среды ИИ-агент на машинной скорости через API собирал информацию о сети, добавлял скрытые ключи к существующим приложениям и пытался выдать себе права глобального администратора. Весь путь от выбора цели до высших прав занимал **менее 3 часов** (в отдельных кампаниях ARTEX, по данным Cloudflare и CrowdStrike, — **от 20 минут**).

* **Переломная точка:** избыточные постоянные права, выданные стороннему облачному приложению, и отсутствие контроля за его нетипичными действиями.
* **Как разорвать заранее:** инвентаризировать все доверенные токены и сервисные учётные записи, выдавать им только минимально нужные права и автоматически разрывать «прямые мосты» от сторонних интеграций к ролям администратора.

---

### Инцидент 3. ARMORY CASTLE и Cisco Catalyst SD-WAN: захват сети через SSH-ключи и скрытый `root`
* **Кто расследовал:** Google Threat Intelligence Group (Mandiant) и CISA (экстренная директива ED 26-03)
* **Когда:** 2026
* **Источники:**
  * [Google Cloud / Mandiant — Zero-day exploitation of Cisco Catalyst SD-WAN Manager](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-exploitation-cisco-catalyst-sd-wan-manager)
  * [CISA — Supplemental Direction ED 26-03: Hunt and Hardening Guidance for Cisco SD-WAN Systems](https://www.cisa.gov/news-events/directives/supplemental-direction-ed-26-03-hunt-and-hardening-guidance-cisco-sd-wan-systems)

**Как шла цепочка:**
1. Группировка ARMORY CASTLE (ранее UNC5221) получала первичный доступ к узлу управления корпоративной сетью (Cisco Catalyst SD-WAN Manager) через неавторизованное подключение пиринга и манипуляцию учётными данными.
2. Загрузив специально подготовленный файл, злоумышленники использовали уязвимость повышения прав (**CVE-2026-20245**) и превратились из обычного сетевого администратора в полного суперпользователя (`root`).
3. Получив `root`, атакующие создали скрытую учётную запись (`troot`) и подбросили свои открытые ключи в файл доверенных SSH-ключей (`authorized_keys`).
4. Используя обычный протокол SSH и доверие между сетевыми узлами, они перепрыгнули на остальные контроллеры и маршрутизаторы внутри сети, после чего аккуратно зачистили журналы и историю команд.

* **Переломная точка:** сетевой сегмент управления (management plane) не был жёстко изолирован, а переходы по SSH между узлами управления не контролировались.
* **Как разорвать заранее:** изолировать плоскость управления от остальной сети, регулярно проверять `authorized_keys` и список локальных пользователей, запрещать произвольный внутренний SSH между узлами.

---

### Инцидент 4. GhostApproval: подброс SSH-ключа на машину разработчика через ИИ-помощника
* **Кто расследовал:** Wiz Research
* **Когда:** июль 2026
* **Источник:** [Wiz — GhostApproval: A Trust Boundary Gap in AI Coding Assistants](https://www.wiz.io/blog/ghostapproval-a-trust-boundary-gap-in-ai-coding-assistants)

**Как шла цепочка:**
1. Разработчик открывал проект из внешнего репозитория в одном из популярных ИИ-помощников для программирования (проблема затронула сразу 6 крупных инструментов).
2. В проекте лежала безобидная на вид ссылка на файл (символическая ссылка / symlink), которая на самом деле вела за пределы папки проекта — прямо в системный файл `~/.ssh/authorized_keys` на Linux/macOS.
3. Когда ИИ-ассистент предлагал «обновить настройки проекта», в окне подтверждения разработчик видел безобидное имя файла (например, `project_settings.json`) и нажимал «Разрешить».
4. В результате на машину разработчика тихо записывался чужой SSH-ключ — атакующий получал постоянный беспарольный вход по SSH на рабочую станцию, откуда открывался путь к корпоративным серверам, VPN и облачным ключам.

* **Переломная точка:** связка «рабочая машина разработчика с широким доступом к серверам + неконтролируемая запись в `~/.ssh/authorized_keys`».
* **Как разорвать заранее:** отслеживать любые изменения доверенных SSH-ключей, не хранить постоянные бессрочные SSH-ключи с доступом в продакшн на локальных ноутбуках и разделять рабочую среду от критичной инфраструктуры.

---

### Инцидент 5. s1ngularity (Nx): как ошибка в CI/CD выгребла SSH-ключи и `.env` с тысяч Linux-машин *(знаковый эталон)*
* **Кто расследовал:** Wiz Research
* **Когда:** август 2025
* **Источник:** [Wiz — s1ngularity Supply Chain Attack](https://www.wiz.io/blog/s1ngularity-supply-chain-attack)

**Как шла цепочка:**
1. В одном из сценариев автоматической сборки (GitHub Actions) популярного инструмента **Nx** нашлась ошибка настройки прав. Через неё атакующие украли токен публикации пакетов в npm.
2. Злоумышленники выложили заражённую версию пакета. Когда разработчики или Linux-серверы сборки обновляли зависимости, запускался скрытый скрипт.
3. Скрипт собирал с диска всё, что нужно для прыжка дальше: **приватные SSH-ключи (`~/.ssh/`)**, файлы `.env` с паролями от баз и облаков, токены GitHub и npm. Более того, скрипт запускал установленные у разработчика локальные ИИ-утилиты командной строки с отключёнными ограничениями, заставляя их искать скрытые секреты по всей файловой системе.
4. Собранные ключи автоматически выгружались в открытые репозитории на GitHub, а затем украденные токены использовались во второй волне — для массового открытия приватного корпоративного кода.

* **Переломная точка:** хранение незашифрованных SSH-ключей и бессрочных токенов на дисках сборочных серверов и машин разработчиков.
* **Как разорвать заранее:** выявлять и удалять лежащие в открытом виде SSH-ключи и файлы `.env` на хостах, использовать короткоживущие токены вместо постоянных ключей.

---

### Инцидент 6. Storm-0501: путь от одного локального сервера до уничтожения облака без шифровальщика *(знаковый эталон)*
* **Кто расследовал:** Microsoft Threat Intelligence
* **Когда:** август 2025 (продолжение атак в 2026)
* **Источники:**
  * [Microsoft Security Blog — Storm-0501’s evolving techniques lead to cloud-based ransomware (27 авг 2025)](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/)
  * [Microsoft Security Blog — Storm-0501 ransomware attacks expanding to hybrid cloud environments](https://www.microsoft.com/en-us/security/blog/2024/09/26/storm-0501-ransomware-attacks-expanding-to-hybrid-cloud-environments/)

**Как шла цепочка:**
1. Группировка заходила в локальную сеть компании через уязвимый внешний сервер или купленные украденные пароли.
2. Внутри сети стандартными админскими утилитами атакующие выгружали пароли домена (Active Directory) и целенаправленно искали незащищённый сервер синхронизации с облаком (**Microsoft Entra Connect**).
3. Через учётную запись синхронизации (`MSOL_`) они находили гибридного администратора облака, у которого не была включена двухфакторная аутентификация (MFA), сбрасывали его пароль на земле — и изменение автоматически улетало в облако.
4. Зайдя в облако Azure под правами глобального админа, злоумышленники даже не запускали вирус-шифровальщик: они просто скачали данные и удалили облачные серверы вместе с резервными копиями.

* **Переломная точка:** «мостик» между локальной сетью и облаком — сервер синхронизации без защиты и гибридный администратор без MFA.
* **Как разорвать заранее:** полностью отделить облачных администраторов от локального домена, включить строгую MFA и заранее находить на графе такие «мосты» из локальной сети в облако.

> **Дополнительный эталон (август 2025, Google Threat Intelligence & Cloudflare):** взлом **Salesloft Drift (UNC6395)** ([отчёт Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift)). Украв OAuth-токены одного чат-бота, атакующие зашли в CRM-системы более **700 компаний** (включая Cloudflare, Palo Alto Networks и Zscaler) в обход MFA — и искали там не клиентские базы, а **сохранённые в переписке и тикетах AWS-ключи, токены Snowflake и пароли**, чтобы через них двигаться дальше в инфраструктуру.

---

## 2. Почему скорость обнаружения (< 2 минуты) критична в 2026 году

Ещё 3–4 года назад у защитников были часы и дни, чтобы заметить проникновение и перекрыть злоумышленнику путь к главным серверам. В 2026 году этот запас времени исчез.

### Реальные цифры скорости атак из отчётов Tier-1 (2026)

| Метрика | Значение в 2026 | Источник (Tier-1) | Что это значит простыми словами |
| :--- | :--- | :--- | :--- |
| **Среднее время прорыва (Breakout Time)** | **29 минут** *(быстрее на 65% за год)* | [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/) | В среднем меньше чем за полчаса после входа хакер уже перепрыгнул на соседние серверы. |
| **Рекордное время прорыва** | **27 секунд** | [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/global-threat-report/) | При автоматизации прыжок на второй сервер происходит быстрее, чем человек откроет почту. |
| **Первая кража данных после входа** | **4 минуты** *(CHATTY SPIDER)* | [CrowdStrike 2026 Global Threat Report](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/) | Данные начинают утекать почти мгновенно после получения первичного доступа. |
| **Передача доступа от «взломщика» к вымогателям** | **22 секунды** *(медиана)* | [Mandiant M-Trends 2026](https://security.googlecloudcommunity.com/google-threat-intelligence-3/announcing-m-trends-2026-data-insights-and-strategies-from-the-frontlines-7123) | Продавцы доступа и исполнители работают почти синхронно через автоматизацию. |
| **Полный цикл: от входа до выгрузки данных** | **72 минуты** *(в 4 раза быстрее года ранее)* | [Unit 42 Global IR Report 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) | В самых быстрых атаках всё заканчивается за один час с небольшим. |
| **Полный захват облака ИИ-оркестратором (ARTEX)** | **20 минут – 3 часа** | [Microsoft (окт 2026)](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) / [Cloudflare (ноя 2026)](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/) | ИИ-агент сам сканирует, подбирает ключи и строит маршрут к админским правам. |
| **Сколько хакеры сидят незамеченными (Dwell Time)** | **14 дней** *(шпионаж — **122 дня**)* | [Mandiant M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) | Без анализа связей внутри сети атакующего не видят неделями и месяцами. |

### Почему именно ИИ-агенты сломали старую защиту
* **Проб и ошибок больше нет — всё идёт параллельно.** По наблюдениям **Cloudflare** (ноябрь 2026) и **Wiz** (октябрь 2026), ИИ-оркестраторы не ждут, пока человек прочитает ошибку. Если один путь закрыт, агент за секунду переписывает запрос и пробует соседний сервер или другой украденный токен.
* **Антивирусы слепы к «легальному» движению.** **Cisco Talos** и **Elastic Security Labs** (ноябрь 2026) фиксируют, что злоумышленники работают через встроенные системные инструменты (SSH, PowerShell, curl, облачные API) и даже через подписанные ИИ-приложения. Вредоносного файла на диске может вообще не быть — есть только цепочка разрешённых переходов.
* **Почему наш ориентир «< 2 минуты» — ключевое преимущество:** если полный прорыв занимает в среднем 29 минут (а при ИИ-атаке первые шаги происходят за секунды и минуты), то ручной аудит сети раз в полгода или тяжёлое сканирование, идущее часами, безнадёжно опаздывают. Система, которая за **< 2 минуты** строит полную карту путей атак и показывает, где разорвать цепочку, позволяет:
  1. **До атаки** — прогонять проверку после каждого изменения инфраструктуры (в CI/CD или по расписанию) и убирать опасные связки раньше, чем их найдёт ИИ-сканер.
  2. **Во время инцидента** — за 1–2 минуты увидеть, куда именно атакующий может дотянуться со скомпрометированного узла, и перекрыть этот узел до завершения прорыва.

---

## 3. Главные выводы Tier-1, которые мы встраиваем в нашу систему (аргументы для жюри)

Эти 6 выводов напрямую опираются на отчёты гигантов 2026 года — их можно использовать и в архитектуре продукта, и в ответах на вопросы жюри:

1. **Искать пути атак (граф), а не просто список уязвимостей** *(ссылка на [Wiz](https://www.wiz.io/blog/lateral-movement-risks-in-the-cloud-and-how-to-prevent-them-part-1-the-network-layer))*  
   *Что встраиваем:* система связывает воедино открытые порты/уязвимые сервисы + найденные на хостах SSH-ключи/пароли/токены + сетевую достижимость. Вместо «у вас 500 проблем» пользователь получает «вот 3 коротких пути до базы данных и 1 точка, которая закрывает их все».
2. **Учётные данные и ключи — главная «валюта» переходов** *(ссылка на [Unit 42 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) — ~89% инцидентов, и [Cloudflare 2026 Threat Report](https://blog.cloudflare.com/2026-threat-report/))*  
   *Что встраиваем:* приоритетное выявление сохранённых приватных SSH-ключей без пароля, записей в `authorized_keys`, одинаковых/общих паролей на разных хостах, открытых `.env` и токенов в конфигах.
3. **Забытые тестовые серверы (staging/dev) — любимая дверь для ИИ-атак** *(ссылка на [Cloudflare, ноябрь 2026](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/))*  
   *Что встраиваем:* граф обязательно включает не только «боевые» (production) серверы, но и тестовые/вспомогательные узлы и бастионы, показывая, есть ли с них переход по SSH или общим ключам в критичный сегмент.
4. **Предиктивный разрыв цепочки («choke points»)** *(ссылка на Microsoft Threat Intelligence — концепция Predictive Shielding)*  
   *Что встраиваем:* расчёт **минимального набора действий** для разрыва максимального числа путей (например: «удалите этот 1 общий SSH-ключ с jump-хоста — и вы закроете 8 из 10 путей к базе данных»).
5. **Межслойные переходы (Linux ↔ сеть ↔ облако)** *(ссылка на [Unit 42 2026](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) — 87% атак охватывают несколько слоёв, и [Microsoft Storm-0501](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/))*  
   *Что встраиваем:* единая модель узлов и связей, где локальный Linux-сервер, сервисный аккаунт и облачный ресурс находятся на одном графе, а не в разных разрозненных таблицах.
6. **Скорость < 2 минуты как ответ на 29-минутный breakout time** *(ссылка на [CrowdStrike 2026](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/) и [Mandiant M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026))*  
   *Что встраиваем:* быстрый неинвазивный сбор конфигурации и мгновенный расчёт критичных маршрутов, чтобы команда безопасности успевала принимать решения быстрее, чем разворачивается автоматизированная атака.

---

## 4. Проверенные первоисточники (Tier-1)

* **CrowdStrike:** [2026 Global Threat Report (обзор)](https://www.crowdstrike.com/en-us/global-threat-report/) и [официальный пресс-релиз с метриками breakout time](https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/)
* **Palo Alto Networks Unit 42:** [2026 Unit 42 Global Incident Response Report (блог, февраль 2026)](https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report/) и [страница отчёта](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report)
* **Mandiant / Google Threat Intelligence:**
  * [M-Trends 2026 (блог Google Cloud)](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) и [M-Trends Executive Edition](https://cloud.google.com/security/resources/m-trends-executive-edition)
  * [M-Trends 2026: данные с передовой (включая 22-секундную передачу доступа)](https://security.googlecloudcommunity.com/google-threat-intelligence-3/announcing-m-trends-2026-data-insights-and-strategies-from-the-frontlines-7123)
  * [Zero-day exploitation of Cisco Catalyst SD-WAN Manager (ARMORY CASTLE)](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-exploitation-cisco-catalyst-sd-wan-manager)
  * [Data theft from Salesforce instances via Salesloft Drift (UNC6395)](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift)
* **Microsoft Threat Intelligence:**
  * [Storm-0940 uses ARTEX agentic AI in ConnectWise supply chain compromise (21 октября 2026)](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)
  * [Storm-0501’s evolving techniques lead to cloud-based ransomware (27 августа 2025)](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/)
  * [Storm-0501 ransomware attacks expanding to hybrid cloud environments](https://www.microsoft.com/en-us/security/blog/2024/09/26/storm-0501-ransomware-attacks-expanding-to-hybrid-cloud-environments/)
* **Wiz Research / Wiz CIRT:**
  * [Loud, Fast, and Everywhere: Anatomy of a Real AI-Driven Cloud Attack (октябрь 2026)](https://www.wiz.io/blog/anatomy-of-ai-driven-cloud-attacks)
  * [GhostApproval: A Trust Boundary Gap in AI Coding Assistants (июль 2026)](https://www.wiz.io/blog/ghostapproval-a-trust-boundary-gap-in-ai-coding-assistants)
  * [Cloud Threat Highlights: H1 2026](https://www.wiz.io/blog/cloud-threat-highlights-h1-2026)
  * [s1ngularity Supply Chain Attack (август 2025)](https://www.wiz.io/blog/s1ngularity-supply-chain-attack)
  * [Lateral Movement Risks in the Cloud — Part 1: The Network Layer](https://www.wiz.io/blog/lateral-movement-risks-in-the-cloud-and-how-to-prevent-them-part-1-the-network-layer)
* **Cloudflare (Cloudforce One):**
  * [Adapting to AI penetration testing orchestrators (13 ноября 2026)](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/)
  * [2026 Cloudflare Threat Report (3 марта 2026)](https://blog.cloudflare.com/2026-threat-report/)
* **CISA:** [Supplemental Direction ED 26-03: Hunt and Hardening Guidance for Cisco SD-WAN Systems](https://www.cisa.gov/news-events/directives/supplemental-direction-ed-26-03-hunt-and-hardening-guidance-cisco-sd-wan-systems)
* **Cisco Talos & Elastic Security Labs:**
  * [Cisco Talos — AI Threat Research](https://blog.talosintelligence.com/category/ai/)
  * [Elastic Security Labs — Threat Command Report (ноябрь 2026, PDF)](https://www.elastic.co/pdf/elastic-threats-etc-elastic-security-threat-command-nov-2026.pdf)
