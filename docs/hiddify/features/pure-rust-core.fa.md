<div dir="rtl">

# هستهٔ خالص Rust و libbox (Pure-Rust core and libbox)

[English](pure-rust-core.en.md) · [همهٔ قابلیت‌های هیدیفای](../index.fa.md)

`hiddify-sing-box` و تمام کتابخانه‌های پروتکل، ترنسپورت، DNS و TUN پیرامون آن به‌صورت یک فضای کاری
(Cargo workspace) صددرصد خالص Rust بر پایهٔ ورودی/خروجی ناهمگام Tokio اجرا می‌شوند؛ بدون runtime زبان
Go، بدون پل CGO و بدون وابستگی به OpenSSL 3.

## چرا از آن استفاده کنیم

اجرای یک موتور کامل پراکسی درون افزونه‌های تونل موبایل (مانند NetworkExtension در iOS با سقف سخت‌گیرانهٔ
۵۰ مگابایت حافظه) و سرورهای چندگیگابیتی، محدودیت‌های ذاتی ترکیب Go + CGO را آشکار می‌کند:

- **حافظهٔ قابل پیش‌بینی بدون جهش‌های GC:** مالکیت قطعی حافظه در Rust نیاز به حاشیهٔ امن جمع‌آوری زباله
  و کپی‌های تکراری مرز CGO را از میان برمی‌دارد تا پروفایل‌های بزرگ در محدودهٔ حافظهٔ موبایل جا شوند.
- **زمان‌بند ناهمگام یکپارچه:** تمام جریان‌های TCP، بسته‌های UDP، پشتهٔ TUN (`sing-tun`)، چندگانه‌سازها
  (`sing-mux`)، تونل‌های QUIC (`quinn`) و پایشگرهای پس‌زمینه روی یک runtime مشترک Tokio اجرا می‌شوند.
- **پشتهٔ TLS بدون تداخل نمادها:** TLS استاندارد ۱٫۲/۱٫۳، REALITY، ACME و QUIC روی `rustls` (`ring`)
  اجرا می‌شوند و شبیه‌سازی اثرانگشت مرورگر (`uTLS`) و `sing-openvpn` به شکل مشترک از `rama-boring`
  (BoringSSL) استفاده می‌کنند؛ در نتیجه هیچ تداخل نماد C با OpenSSL رخ نمی‌دهد.

## چطور از فیلترینگ عبور می‌کند

هستهٔ Rust سازگاری ۱۰۰٪ با قالب پیکربندی JSON/JSONC و پروتکل سیم تمام ابزارهای ضدسانسور هیدیفای را
حفظ می‌کند: REALITY (شامل key share ترکیبی ML-KEM-768 و تکه‌تکه کردن)، تکه‌تکه کردن و ترفندهای TLS،
XHTTP، ‏mKCP، ‏XDRIVE، ‏finalmask، رمزگذاری VLESS، ‏WARP (روی WireGuard، ‏AmneziaWG 3.1 و MASQUE همراه با
اسکنر endpoint و نویز)، سایفون، Sudoku، ‏Mieru، ‏TrustTunnel، ‏DNSTT، ‏MasterDNS، ‏Soar، ‏GooseRelay،
تونل تماس، Bond، ‏NaiveProxy، ‏Tor، ‏OpenConnect، ‏OpenVPN، ‏Tailscale و DNSCrypt.

## چطور کار می‌کند

فضای کاری شامل ۱۶ crate با تضمین `#![forbid(unsafe_code)]` در سراسر موتور اصلی است:

- **`sing-box-option`:** پارسر و سریالایزر کامل JSON و JSONC (با پشتیبانی کامنت) برای تمام گزینه‌های
  sing-box نسخهٔ v1.15 و هیدیفای، شامل تحمل خطای `hinvalid` و مشخصات `hlazy`.
- **`sing-box-common`:** رابط‌های مشترک (`Lifecycle`، ‏`Inbound`، ‏`Outbound`، ‏`Endpoint`، ‏`Router`)،
  خط لولهٔ شماره‌گیر (`tls_fragment`، ‏`tls_tricks`، ‏`finalmask`، ‏PROXY protocol)، موتور دوگانهٔ TLS
  (`rustls` + `rama-boring`، ‏REALITY، ‏ECH، ‏ACME)، تحلیلگر امنیت و `MonitoringHub`.
- **`sing-box-dns`:** مسیریاب و کلاینت کامل DNS با پشتیبانی UDP، ‏TCP، ‏DoT، ‏DoH، ‏DoQ، ‏HTTP/3، ‏Hosts
  (`sslip.io`)، ‏FakeIP، ‏DHCP، ‏mDNS، ‏SDNS (DNSCrypt)، ‏`group`، ‏`multi` (HMRD)، ‏`bypass_if_failed` و
  مدیریت هوشمند IPv6 بر اساس خروجی.
- **`sing-box-route`:** موتور قاعده‌ها و مجموعهٔ قاعده‌ها (کامپایلر و دی‌کامپایلر `.srs` نسخه‌های ۱ تا ۵،
  تطبیق‌دهندهٔ فشردهٔ دامنه و AdGuard، ‏`IpSet`)، تشخیص پروتکل (sniffing)، بازنگاشت FakeIP و رهگیری اتصال‌ها.
- **`sing-box-transport`:** تمام ترنسپورت‌های V2Ray و هیدیفای (`ws`، ‏`http`، ‏`grpc`، ‏`httpupgrade`،
  `quic`، ‏`xhttp`، ‏`kcp`، ‏`xdrive`، ‏`raw`)، ‏`simple-obfs` و چندگانه‌سازها (`smux`، ‏`yamux`، ‏`h2mux`، ‏`rmux`).
- **`sing-box-protocol`:** تمامی ۲۶ ورودی، ۳۵ خروجی، ۶ گروه خروجی (`selector`، ‏`urltest`، ‏`balancer`،
  `fallback`، ‏`hlazy`، ‏`hinvalid`) و ۱۱ ‏endpoint.
- **`sing-box`:** موتور چرخهٔ حیات چهارمرحله‌ای `Box`، بارگذاری مجدد زندهٔ توپولوژیک (`HotReload` و
  `IsTunChanged` با حفظ پورت و انتخاب گروه)، کنترلر Clash REST/WS، سرویس آمار gRPC سازگار با V2Ray،
  کش پایدار `redb` و ابزار خط فرمان `clap`.
- **`libbox`:** کیت بومی Rust (`SetupOptions`، ‏`PlatformInterface`، ‏`BoxService`، ‏`StartedService`،
  ارتباط بین‌پروسه‌ای `CommandServer`/`CommandClient` روی سوکت یونیکس یا TCP و پاک‌ساز اطلاعات حساس
  گزارش‌ها) برای `hiddify-core` و اپ‌های موبایل و دسکتاپ.

## پیکربندی

پیکربندی‌های موجود JSON و JSONC بدون هیچ تغییری بارگذاری می‌شوند:

```json
{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ]
}
```

| Crate / باینری | نقش | نقطهٔ ورود |
|---|---|---|
| `sing-box` (CLI) | سرویس مستقل، اعتبارسنج و قالب‌بند پیکربندی، تولیدکنندهٔ کلید و ابزار `.srs` | `cargo run -p sing-box -- run -c config.json` |
| `sing_box::Box` | موتور ناهمگام قابل جاسازی با پشتیبانی `hot_reload` و `is_tun_changed` | `sing_box::Box::new(options)` |
| `libbox` | سرویس موبایل/دسکتاپ `StartedService` + سرور IPC و پاک‌ساز گزارش‌ها | `libbox::BoxService::new(json, platform)` |

### نکته‌ها

- در سیستم‌های یونیکس، ارسال سیگنال `SIGHUP` به `sing-box run` پیکربندی را به‌صورت درجا با
  `Box::hot_reload` اعمال می‌کند، بدون آن‌که اتصال‌های بدون تغییر قطع شوند یا پورت‌های شنود دوباره بسته و باز شوند.
- وضعیت پایدار (`experimental.cache_file`) در پایگاه دادهٔ خالص Rust از نوع `redb` ذخیره می‌شود؛ اگر فایل
  قدیمی BoltDB از نسخه‌های پیشین وجود داشته باشد، به‌طور خودکار بازسازی می‌شود.

## همچنین ببینید

- [خروجی‌های تنبل و keep top](groups/keep-top.fa.md)
- [پایش](groups/monitoring.fa.md)
- [ملاحظات اپ](../app_considerations.md)

</div>
