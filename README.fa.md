<p align="center">
  <img src="assets/banner.jpg" alt="bale-ssh — دروازه‌ی چندکاربره‌ی SSH برای پیام‌رسان بله" width="100%" />
</p>

<p align="center">
  <strong>اتصال SSH و مدیریت فایل SFTP برای هر سرور لینوکسی، مستقیم از داخل پیام‌رسان بله — بدون نصب هیچ ابزاری روی سرور شما.</strong>
</p>

<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/Docs-English-0D1117?style=flat&labelColor=161B22&color=10B981" alt="English README"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0D1117?style=flat&labelColor=161B22&color=30363D" alt="MIT License"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Go-1.26%2B-0D1117?style=flat&logo=go&logoColor=10B981&labelColor=161B22" alt="Go 1.26+"></a>
</p>

---

`bale-ssh` یک دروازه‌ی SSH متن‌باز و چندکاربره (Multi-Tenant) برای پیام‌رسان بله از تیم [TheBootSector](https://github.com/TheBootSector) است. هر کاربری می‌تواند بدون نصب ایجنت روی سرور مقصد، صرفاً با باز کردن ربات در بله به سرور لینوکسی خودش (`host:port`) وصل شود، دستور اجرا کند و فایل‌ها را از طریق SFTP مدیریت کند.

این پروژه هم به‌صورت سرویس عمومی مرکزی اجرا می‌شود و هم به‌شکل یک تک‌باینری استاتیک Go کاملاً قابل **Self-Host** است.

## معماری سیستم

<p align="center">
  <img src="assets/architecture.jpg" alt="معماری bale-ssh" width="100%" />
</p>

API رسمی بله (`tapi.bale.ai`) محدودیت‌های خاصی دارد که پورت مستقیم ربات‌های تلگرامی را دچار خطا می‌کند (`parse_mode` نادیده گرفته می‌شود، `callback_data` حداکثر ۶۴ بایت است، سقف پیام ۴۰۹۶ کاراکتر است و وب‌هوک هدر `secret_token` ندارد). کل معماری `bale-ssh` حول همین واقعیت‌ها طراحی شده است:

- **کلاینت بومی و سبک بله:** پیاده‌سازی تایپ‌شده روی `net/http` با صف Rate-Limit مجزا برای هر کاربر، مدیریت خودکار `429 retry_after`، تنظیم IPv4/HTTP 1.1 و پشتیبانی بومی از `PROXY_URL` (`socks5://` و `http://`).
- **فایل‌منیجر شیشه‌ای روی SFTP:** پیمایش پوشه‌ها، دانلود و آپلود فایل، مرتب‌سازی و صفحه‌بندی با توکن‌های کوتاه سشنی (`cd:3`، `dl:7`، `pg:2`) زیر سقف ۶۴ بایت.
- **مدیریت خروجی ۴۰۹۶ کاراکتری:** پاک‌سازی کدهای ANSI، ویرایش درجا با Debounce بالای ۱.۲ ثانیه، صفحه‌بندی خروجی‌های بلند و ارسال خودکار فایل `.log`.
- **چت تمیز:** به‌روزرسانی کنترل‌پنل روی یک پیام واحد و حذف Best-Effort پیام‌های موقت دستور کاربر.

## مدل امنیتی

> **مرز اعتماد:** در نمونه‌ی عمومی (Hosted)، ترافیک هم از سرورهای بله (بدون رمزنگاری سرتاسری روی Bot API) و هم از سرور Gateway عبور می‌کند. به‌جای ارسال پسورد در چت، از کلید عمومی قابل‌لغو `Ed25519` استفاده کنید یا باینری پروژه را روی سرور خودتان بالا بیاورید.

| لایه | سازوکار حفاظتی |
| :--- | :--- |
| **محافظت در برابر SSRF** | مسدودسازی IPهای loopback، رنج‌های خصوصی RFC1918 و `169.254.169.254` پس از DNS Resolution در Dialer اختصاصی. |
| **چرخه‌ی عمر کلیدها** | نگه‌داری موقت سشن‌ها فقط در RAM؛ بدون ذخیره روی دیسک و پاک‌سازی کامل پس از `/disconnect` یا تایم‌اوت بیکاری. |
| **تأیید کلید میزبان** | بررسی `known_hosts` مجزا برای هر کاربر (TOFU با تأیید اثر انگشت SHA256)؛ استفاده از `InsecureIgnoreHostKey` ممنوع است. |
| **سانسور اسرار خروجی** | اسکنر خطی RE2 پیش از ارسال خروجی به `tapi.bale.ai` کلیدهای AWS، توکن گیتهاب، بلاک `PRIVATE KEY`، JWT و `.env` را ماسک می‌کند. |
| **ایزوله‌سازی کاربران** | محدودیت سشن هم‌زمان و صف ارسال مجزا به‌ازای هر `user_id` (`int64`) در چت‌های خصوصی. |

جزئیات بیشتر در [SECURITY.md](SECURITY.md) و قوانین توسعه در [AGENTS.md](AGENTS.md) مستند شده است.

## نقشه راه

- **فاز ۱ — معماری و تست زنده‌ی API بله** *(انجام‌شده)*
  - [x] طراحی معماری Multi-Tenant، مدل تهدید و ساختار پایه ریپازیتوری
  - [x] تست زنده‌ی `tapi.bale.ai` (`deleteMessage` روی پیام ربات و کاربر، رندر `*bold*` و monospace، دکمه‌های `copy_text` و `style`، پاسخ stub برای `editMessageText`، سقف ۴۰۹۶ کاراکتر و رفت‌وبرگشت `sendDocument`/`getFile`)
  - [ ] تست زنده‌ی رفتار کانال برای رله‌ی رمزنگاری‌شده‌ی فاز ۳
- **فاز ۲ — هسته‌ی MVP با Go** *(انجام‌شده)*
  - [x] کلاینت بله با صف `429`، `PROXY_URL` و Long Polling / Webhook
  - [x] موتور SSH/SFTP چندکاربره با Dialer ضد-SSRF، کلید `Ed25519`، `known_hosts` و فیلتر RE2
  - [x] فایل‌منیجر شیشه‌ای با صفحه‌بندی، مرتب‌سازی و مدیریت ۴۰۹۶ کاراکتر
- **فاز ۳ — ترمینال تعاملی و رله‌ی رمزنگاری‌شده** *(پیاده‌سازی‌شده؛ تست زنده‌ی کانال باقی مانده)*
  - [x] مینی‌اپ اختیاری بله (`xterm.js` داخلی‌شده در باینری + `wss://` بدون وابستگی اضافه، با احراز هویت `Bale.WebApp.initData` HMAC-SHA256) برای `vim` و `htop`
  - [x] پروتکل رله‌ی رمزنگاری‌شده (`AES-256-GCM` + `HKDF-SHA256`، قطعه‌بندی پیام و ضد-Replay) برای انتقال امن پیام‌های JSON و LLM Function Calling — جزئیات در [docs/relay-protocol.md](docs/relay-protocol.md)

## مشارکت و مجوز

پیش از ارسال PR، فایل‌های [CONTRIBUTING.md](CONTRIBUTING.md) و [AGENTS.md](AGENTS.md) را بخوانید. منتشرشده تحت مجوز [MIT](LICENSE) توسط [TheBootSector](https://github.com/TheBootSector).
