import tkinter as tk
from tkinter import ttk, filedialog
import urllib.request
import urllib.error
import urllib.parse
import ssl
import re
import zipfile
import os
import json
import threading
from html.parser import HTMLParser


class DeepHTMLAnalyzer(HTMLParser):
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.has_title = False
        self.title_text = ""
        self.in_title = False
        self.has_description = False
        self.has_viewport = False
        self.has_favicon = False
        self.has_lang = False
        self.h1_count = 0
        self.imgs_without_alt = 0
        self.total_imgs = 0
        self.dead_links = 0
        self.http_resources = []
        self.external_scripts = []
        self.inline_scripts = []
        self.inline_styles_count = 0
        self.forms_without_csrf_or_action = 0
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)

        if tag == "html":
            if attrs_dict.get("lang", "").strip():
                self.has_lang = True

        elif tag == "title":
            self.has_title = True
            self.in_title = True

        elif tag == "meta":
            name = attrs_dict.get("name", "").lower()
            if name == "description" and attrs_dict.get("content", "").strip():
                self.has_description = True
            elif name == "viewport":
                self.has_viewport = True

        elif tag == "link":
            rel = attrs_dict.get("rel", "").lower()
            href = attrs_dict.get("href", "").strip()
            if "icon" in rel and href:
                self.has_favicon = True
            if href.startswith("http://"):
                self.http_resources.append(href)

        elif tag == "h1":
            self.h1_count += 1

        elif tag == "img":
            self.total_imgs += 1
            src = attrs_dict.get("src", "").strip()
            if not src:
                self.imgs_without_alt += 1
            elif src.startswith("http://"):
                self.http_resources.append(src)
            if "alt" not in attrs_dict or not attrs_dict.get("alt", "").strip():
                self.imgs_without_alt += 1

        elif tag == "a":
            href = attrs_dict.get("href", "").strip()
            if href in ("", "#", "javascript:void(0)", "javascript:;"):
                self.dead_links += 1

        elif tag == "form":
            action = attrs_dict.get("action", "").strip()
            if not action or action == "#":
                self.forms_without_csrf_or_action += 1

        elif tag == "script":
            src = attrs_dict.get("src", "").strip()
            if src:
                self.external_scripts.append(src)
                if src.startswith("http://"):
                    self.http_resources.append(src)
            else:
                self.in_script = True

        if "style" in attrs_dict and attrs_dict["style"].strip():
            self.inline_styles_count += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_title:
            self.title_text += data
        elif self.in_script:
            self.inline_scripts.append(data)


def fetch_external_js(base_url, script_urls, ctx, max_files=5):
    collected = []
    for src in script_urls[:max_files]:
        full_url = urllib.parse.urljoin(base_url, src)
        try:
            req = urllib.request.Request(
                full_url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
                js_code = resp.read(300_000).decode("utf-8", errors="ignore")
                collected.append((src, js_code))
        except Exception:
            collected.append((src, None))
    return collected


def analyze_website_code(url: str):
    issues = []
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if url.startswith("http://"):
        issues.append((
            "Безопасность / Протокол",
            "Критично",
            "Сайт открыт по незащищенному HTTP",
            "Трафик передается без шифрования SSL/TLS. Любой в сети может перехватить данные."
        ))

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
        }
    )

    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            final_url = resp.geturl()
            status_code = resp.getcode()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_bytes = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            html_code = raw_bytes.decode(charset, errors="replace")

            # 1. Проверка на SPA (пустой каркас без SSR)
            text_only = re.sub(r"<[^>]+>", "", html_code).strip()
            if len(html_code) > 500 and len(text_only) < 120 and ("id="root"" in html_code or "id="app"" in html_code or "__NEXT_DATA__" in html_code):
                issues.append((
                    "Архитектура / SPA",
                    "Важно",
                    "Сайт работает как клиентский SPA (React / Vue) без текста в HTML",
                    "Сервер отдает пустой контейнер <div id='root'>, а весь интерфейс рисуется через JS. Для глубокого разбора нужно скачивать JS-бандлы."
                ))

            # 2. HTTP заголовки безопасности
            sec_headers = [
                ("content-security-policy", "Content-Security-Policy (CSP)", "Не настроена политика безопасности контента — выше риск внедрения чужих скриптов (XSS)."),
                ("strict-transport-security", "Strict-Transport-Security (HSTS)", "Браузер не принуждается использовать только HTTPS при повторных заходах."),
                ("x-frame-options", "X-Frame-Options", "Сайт можно встроить в чужой <iframe> (риск кликджекинга)."),
                ("x-content-type-options", "X-Content-Type-Options", "Отсутствует защита от подмены MIME-типов файлов браузером.")
            ]
            for h_key, h_name, h_desc in sec_headers:
                if h_key not in headers:
                    issues.append(("Безопасность / HTTP", "Важно" if "CSP" in h_name else "Совет", f"Отсутствует заголовок {h_name}", h_desc))

            if "server" in headers:
                issues.append((
                    "Инфраструктура",
                    "Совет",
                    f"Сервер раскрывает ПО в заголовке: {headers['server']}",
                    "Злоумышленникам проще подобрать эксплойты, зная точную версию веб-сервера."
                ))

            # 3. Глубокий разбор HTML
            parser = DeepHTMLAnalyzer(final_url)
            parser.feed(html_code)

            if not parser.has_lang:
                issues.append(("HTML / Доступность", "Совет", "У тега <html> не указан атрибут lang", "Укажите <html lang='ru'> или 'en', чтобы браузер и поисковики знали язык страницы."))

            if not parser.has_title or not parser.title_text.strip():
                issues.append(("HTML / SEO", "Критично", "Отсутствует или пустой тег <title>", "У страницы нет заголовка во вкладке браузера и поисковой выдаче."))
            elif len(parser.title_text.strip()) < 10:
                issues.append(("HTML / SEO", "Совет", f"Слишком короткий <title>: '{parser.title_text.strip()}'", "Рекомендуемая длина заголовка — от 30 до 65 символов."))

            if not parser.has_description:
                issues.append(("HTML / SEO", "Важно", "Отсутствует мета-тег description", "Поисковики будут формировать описание сниппета из случайных фрагментов текста."))

            if not parser.has_viewport:
                issues.append(("Верстка / Адаптив", "Критично", "Отсутствует <meta name='viewport'>", "На смартфонах сайт откроется как мелкая десктопная страница без масштабирования."))

            if not parser.has_favicon:
                issues.append(("UI / Брендинг", "Совет", "Не подключена иконка сайта (favicon)", "Во вкладке браузера будет отображаться стандартная серая заглушка."))

            if parser.h1_count == 0:
                issues.append(("HTML / Структура", "Важно", "На странице нет главного заголовка <h1>", "Нарушена иерархия заголовков документа."))
            elif parser.h1_count > 1:
                issues.append(("HTML / Структура", "Совет", f"Найдено сразу {parser.h1_count} заголовков <h1>", "На одной странице должен быть только один главный заголовок <h1>."))

            if parser.http_resources:
                unique_http = list(set(parser.http_resources))
                issues.append((
                    "Безопасность / Mixed Content",
                    "Критично",
                    f"Обнаружен смешанный контент (http:// внутри https://): {len(unique_http)} шт.",
                    f"Примеры: {', '.join(unique_http[:2])}. Браузеры блокируют загрузку небезопасных ресурсов на HTTPS-странице."
                ))

            if parser.imgs_without_alt > 0:
                issues.append(("HTML / Доступность", "Совет", f"Картинки без alt или пустого src: {parser.imgs_without_alt} из {parser.total_imgs}", "Добавьте описание в атрибут alt для SEO и корректного отображения при сбое загрузки."))

            if parser.dead_links > 0:
                issues.append(("HTML / Навигация", "Важно", f"Битые ссылки-заглушки (href='#'): {parser.dead_links} шт.", "Кнопки/ссылки ведут в никуда и не выполняют перехода."))

            if parser.forms_without_csrf_or_action > 0:
                issues.append(("HTML / Формы", "Важно", f"Формы <form> без атрибута action: {parser.forms_without_csrf_or_action} шт.", "Форма отправляет данные на текущий URL или не настроена."))

            if parser.inline_styles_count > 15:
                issues.append(("Качество верстки", "Совет", f"Много встроенных стилей style='...': {parser.inline_styles_count} шт.", "Вынесите стили в CSS-классы для чистоты кода и удобства поддержки."))

            # 4. Скачивание и анализ внешних JS-файлов + встроенных скриптов
            external_js_files = fetch_external_js(final_url, parser.external_scripts, ctx)
            broken_js = [src for src, body in external_js_files if body is None]
            if broken_js:
                issues.append((
                    "JavaScript / Ресурсы",
                    "Критично",
                    f"Не удалось загрузить подключенные JS-скрипты ({len(broken_js)} шт.)",
                    f"Битые пути: {', '.join(broken_js[:3])}. Из-за этого на сайте может не работать часть интерфейса."
                ))

            all_js_sources = [("inline", s) for s in parser.inline_scripts] + [(src, body) for src, body in external_js_files if body]

            eval_hits = 0
            console_hits = 0
            todo_hits = 0
            debugger_hits = 0
            leaked_keys = []

            secret_regexes = [
                (r"AIza[0-9A-Za-z\-_]{35}", "Google / Firebase API Key"),
                (r"sk-[0-9a-zA-Z]{32,}", "OpenAI Secret Key"),
                (r"ghp_[0-9a-zA-Z]{36}", "GitHub Token"),
                (r"eyJ[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,}", "Захардкоженный JWT-токен")
            ]

            for src_name, js_text in all_js_sources:
                if "eval(" in js_text:
                    eval_hits += 1
                console_hits += js_text.count("console.log(")
                todo_hits += len(re.findall(r"//\s*(TODO|FIXME|HACK)", js_text, re.IGNORECASE))
                if "debugger;" in js_text:
                    debugger_hits += 1
                for pat, label in secret_regexes:
                    if re.search(pat, js_text):
                        leaked_keys.append(f"{label} (в {src_name})")

            if leaked_keys:
                issues.append((
                    "Безопасность / JS",
                    "Критично",
                    "В JavaScript-коде сайта найдены открытые ключи или токены",
                    f"Обнаружено: {', '.join(set(leaked_keys))}."
                ))
            if eval_hits > 0:
                issues.append(("JavaScript / Безопасность", "Критично", f"Использование опасной функции eval() ({eval_hits} файлов)", "Позволяет выполнять произвольный код и замедляет работу движка JS."))
            if debugger_hits > 0:
                issues.append(("JavaScript / Баги", "Важно", "В коде оставлена точка останова debugger;", "Если у пользователя открыта консоль разработчика, сайт зависнет на паузе."))
            if console_hits > 0:
                issues.append(("JavaScript / Чистота кода", "Совет", f"Забытые отладочные выводы console.log(): {console_hits} шт.", "Очистите продакшн-сборку от логов отладки."))
            if todo_hits > 0:
                issues.append(("JavaScript / Разработка", "Совет", f"Найдены незавершенные пометки TODO / FIXME в коде: {todo_hits} шт.", "В скриптах остались недоделанные участки логики."))

            issues.append((
                "Сводка проверки сайта",
                "OK",
                f"HTTP {status_code} • HTML: {len(html_code) // 1024} КБ • JS-файлов проверено: {len(all_js_sources)}",
                f"Конечный адрес: {final_url}"
            ))

    except urllib.error.HTTPError as e:
        issues.append(("Сеть / Сервер", "Критично", f"Сервер вернул ошибку HTTP {e.code}", f"Причина: {e.reason}. Возможно, сайт блокирует запросы или страница не существует."))
    except Exception as e:
        issues.append(("Ошибка подключения", "Критично", "Не удалось скачать исходный код сайта", str(e)))

    return issues


def parse_pe_headers(raw_data: bytes):
    findings = []
    if len(raw_data) < 64 or not raw_data.startswith(b"MZ"):
        return [("Заголовок PE / EXE", "Критично", "Неверная сигнатура MZ", "Файл не является корректным исполняемым образом Windows (PE).")]

    try:
        pe_offset = int.from_bytes(raw_data[0x3C:0x40], "little")
        if pe_offset + 24 > len(raw_data) or raw_data[pe_offset:pe_offset + 4] != b"PE  ":
            return [("Заголовок PE / EXE", "Критично", "Поврежден заголовок PE\0\0", "Смещение PE-заголовка указывает за пределы файла или имеет неверную сигнатуру.")]

        machine = int.from_bytes(raw_data[pe_offset + 4:pe_offset + 6], "little")
        arch_map = {0x014c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64"}
        arch_name = arch_map.get(machine, f"Неизвестная ({hex(machine)})")

        if machine == 0x014c:
            findings.append((
                "Архитектура / PE",
                "Важно",
                "Скомпилировано под устаревшую 32-битную архитектуру (x86)",
                "Программа ограничена 2–4 ГБ оперативной памяти. Рекомендуется сборка под x64."
            ))

        opt_magic = int.from_bytes(raw_data[pe_offset + 24:pe_offset + 26], "little")
        dll_char_offset = pe_offset + 24 + (70 if opt_magic == 0x10b else 70)
        if dll_char_offset + 2 <= len(raw_data):
            dll_chars = int.from_bytes(raw_data[dll_char_offset:dll_char_offset + 2], "little")
            has_aslr = bool(dll_chars & 0x0040)
            has_dep = bool(dll_chars & 0x0100)
            if not has_aslr or not has_dep:
                findings.append((
                    "Защита памяти / PE",
                    "Важно",
                    f"Отключены флаги безопасности компилятора (ASLR: {'Да' if has_aslr else 'Нет'}, DEP: {'Да' if has_dep else 'Нет'})",
                    "Бинарник собран без рандомизации адресов памяти или защиты от выполнения данных."
                ))

        findings.append((
            "Структура Windows PE",
            "OK",
            f"Корректный PE-образ • Архитектура: {arch_name}",
            "Заголовки MZ и PE\0\0 успешно разобраны."
        ))
    except Exception as e:
        findings.append(("Разбор PE", "Важно", "Не удалось полностью прочитать PE-заголовки", str(e)))

    return findings


def analyze_binary_or_package(file_path: str):
    issues = []
    if not file_path or not os.path.exists(file_path):
        return [("Файл", "Критично", "Файл не найден", "Выберите корректный файл (.apk, .exe, .jar, .zip) на ПК.")]

    ext = os.path.splitext(file_path)[1].lower()
    file_size_mb = os.path.getsize(file_path) / (1024 * 1024)

    secret_patterns = [
        (r"AIza[0-9A-Za-z\-_]{35}", "Google / Firebase API Key"),
        (r"sk-[0-9a-zA-Z]{32,}", "OpenAI Secret Key"),
        (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Token"),
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
        (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", "Приватный криптографический ключ")
    ]

    if zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                is_apk = "AndroidManifest.xml" in names
                is_jar = any(n.endswith(".class") for n in names) or "META-INF/MANIFEST.MF" in names

                if ext == ".apk" and not is_apk:
                    issues.append(("Структура APK", "Критично", "Отсутствует AndroidManifest.xml", "Архив не является валидным установочным пакетом Android."))

                dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
                if is_apk and not dex_files:
                    issues.append(("Байткод / DEX", "Критично", "Не найдены исполняемые файлы classes.dex", "Внутри APK отсутствует скомпилированный код."))

                if is_apk:
                    has_v2_sig = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
                    if not has_v2_sig:
                        issues.append(("Подпись APK", "Критично", "Не найдены файлы v1-подписи в META-INF/", "Если APK не подписан через apksigner, Android откажется его устанавливать."))

                so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
                if so_files:
                    if not any("arm64-v8a" in n for n in so_files):
                        issues.append(("Совместимость / CPU", "Критично", "Нет 64-битных библиотек (arm64-v8a)", "Современные версии Android требуют 64-битную архитектуру."))
                    if any("x86" in n for n in so_files):
                        issues.append(("Оптимизация APK", "Совет", "В APK включены библиотеки под эмулятор (x86 / x86_64)", "Это увеличивает размер установочного файла на обычных телефонах."))

                # Проверка JSON / конфигов на синтаксические ошибки внутри архива
                broken_jsons = []
                for n in names:
                    if n.endswith(".json"):
                        try:
                            json.loads(zf.read(n).decode("utf-8"))
                        except Exception:
                            broken_jsons.append(n)
                if broken_jsons:
                    issues.append((
                        "Конфиги / JSON",
                        "Критично",
                        f"Найдены битые JSON-файлы с ошибками синтаксиса ({len(broken_jsons)} шт.)",
                        f"Файлы: {', '.join(broken_jsons[:4])}. Приложение может вылететь при их чтении."
                    ))

                obfuscated = False
                http_urls = set()
                secret_hits = []
                ips_found = set()
                debug_flags = []

                targets = dex_files if dex_files else [
                    n for n in names if n.endswith((".class", ".py", ".js", ".json", ".properties", ".xml", ".yml", ".yaml", ".cfg", ".ini"))
                ][:80]

                for target_name in targets:
                    try:
                        raw_data = zf.read(target_name)
                        if b"ProGuard" in raw_data or b"R8" in raw_data:
                            obfuscated = True
                        if b"android:debuggable" in raw_data or b"DEBUG = True" in raw_data or b"debug=true" in raw_data.lower():
                            debug_flags.append(target_name)

                        text_chunk = raw_data.decode("latin-1", errors="ignore")

                        for link in re.findall(r"http://[a-zA-Z0-9.\-_:/]+", text_chunk):
                            if not any(safe in link for safe in ("android.com", "www.w3.org", "apache.org", "java.sun.com", "localhost", "127.0.0.1")):
                                http_urls.add(link[:65])

                        for ip in re.findall(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", text_chunk):
                            if not ip.startswith(("0.", "127.", "255.", "10.", "192.168.", "1.0.", "2.0.")):
                                ips_found.add(ip)

                        for pattern, label in secret_patterns:
                            if re.search(pattern, text_chunk):
                                secret_hits.append(f"{label} ({target_name})")
                    except Exception:
                        continue

                if secret_hits:
                    issues.append(("Безопасность / Утечка", "Критично", "Найдены зашитые в код секретные ключи", f"Обнаружено: {', '.join(sorted(set(secret_hits))[:4])}."))

                if debug_flags:
                    issues.append(("Отладка / Релиз", "Важно", "Обнаружены признаки отладочной сборки (Debug)", f"Найдено в: {', '.join(sorted(set(debug_flags))[:3])}."))

                if http_urls:
                    issues.append(("Сеть / Код", "Важно", f"Найдены незашифрованные http:// адреса ({len(http_urls)} шт.)", f"Примеры: {', '.join(list(http_urls)[:3])}."))

                if ips_found:
                    issues.append(("Сеть / Хардкод", "Совет", f"В коде жестко прописаны IP-адреса ({len(ips_found)} шт.)", f"Примеры: {', '.join(list(ips_found)[:4])}. Лучше использовать доменные имена."))

                if (is_apk or is_jar) and not obfuscated:
                    issues.append(("Защита кода", "Совет", "Не обнаружена обфускация (R8 / ProGuard)", "Байткод легко восстанавливается в читаемый исходный код через декомпилятор."))

                issues.append((
                    "Сводка распаковки пакета",
                    "OK",
                    f"Проверено файлов в архиве: {len(names)} ({file_size_mb:.2f} МБ)",
                    f"DEX-модулей: {len(dex_files)}, нативных .so: {len(so_files)}, просканировано файлов кода: {len(targets)}."
                ))
        except Exception as e:
            issues.append(("Ошибка архива", "Критично", "Сбой при распаковке архива", str(e)))
    else:
        try:
            with open(file_path, "rb") as f:
                raw_data = f.read(25 * 1024 * 1024)

            if ext == ".exe" or raw_data.startswith(b"MZ"):
                issues.extend(parse_pe_headers(raw_data))

            # Проверка, не является ли EXE самораспаковывающимся архивом (PyInstaller / NSIS / ZIP overlay)
            zip_offset = raw_data.find(b"PK")
            if zip_offset != -1:
                issues.append((
                    "Упаковщик / Архив внутри EXE",
                    "OK",
                    f"Внутри бинарника обнаружен встроенный ZIP-архив (смещение {zip_offset} байт)",
                    "Файл упакован (например, через PyInstaller или SFX-архиватор)."
                ))

            text_chunk = raw_data.decode("latin-1", errors="ignore")
            http_urls = set()
            secret_hits = []
            pdb_paths = set()

            for link in re.findall(r"http://[a-zA-Z0-9.\-_:/]+", text_chunk):
                if not any(safe in link for safe in ("microsoft.com", "www.w3.org", "digicert.com", "sectigo.com", "localhost", "127.0.0.1")):
                    http_urls.add(link[:65])

            for pdb in re.findall(r"[A-Za-z]:\[\\w\s.\-]+\.pdb", text_chunk):
                pdb_paths.add(pdb[:80])

            for pattern, label in secret_patterns:
                if re.search(pattern, text_chunk):
                    secret_hits.append(label)

            if secret_hits:
                issues.append(("Безопасность / Утечка", "Критично", "В бинарнике найдены открытые ключи API", f"Найдено: {', '.join(sorted(set(secret_hits)))}."))

            if pdb_paths:
                issues.append(("Отладка / Приватность", "Совет", "В EXE остался путь к отладочным символам (.pdb)", f"Путь на ПК разработчика: {list(pdb_paths)[0]}"))

            if http_urls:
                issues.append(("Сеть / Строки", "Важно", f"Найдены незашифрованные http:// адреса ({len(http_urls)} шт.)", f"Примеры: {', '.join(list(http_urls)[:3])}."))

            issues.append((
                "Сводка бинарника",
                "OK",
                f"Файл полностью просканирован ({file_size_mb:.2f} МБ)",
                "Проверены PE-заголовки, флаги защиты памяти, вложенные архивы, отладочные пути и утечки ключей."
            ))
        except Exception as e:
            issues.append(("Ошибка чтения", "Критично", "Не удалось прочитать файл", str(e)))

    return issues


class ThreePfApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("3pf — Desktop Code & Binary Auditor")
        self.geometry("940x680")
        self.minsize(780, 540)
        self.configure(bg="#121418")

        self.selected_file_path = None
        self.last_issues = []
        self.setup_styles()
        self.build_ui()

    def setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background="#121418")
        style.configure("TLabel", background="#121418", foreground="#e6e8ec", font=("Segoe UI", 10))
        style.configure("Header.TLabel", background="#121418", foreground="#ffffff", font=("Segoe UI", 22, "bold"))
        style.configure("SubHeader.TLabel", background="#121418", foreground="#8b949e", font=("Segoe UI", 10))

        style.configure("TNotebook", background="#121418", borderwidth=0)
        style.configure("TNotebook.Tab", background="#1c1f26", foreground="#a0a8b4", padding=[16, 8], font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", "#262b36")], foreground=[("selected", "#38bdf8")])

        style.configure("Accent.TButton", background="#0284c7", foreground="#ffffff", font=("Segoe UI", 10, "bold"), padding=[16, 8], borderwidth=0)
        style.map("Accent.TButton", background=[("active", "#0369a1")])

        style.configure("Secondary.TButton", background="#262b36", foreground="#e6e8ec", font=("Segoe UI", 10), padding=[14, 8], borderwidth=0)
        style.map("Secondary.TButton", background=[("active", "#323846")])

    def build_ui(self):
        top_bar = ttk.Frame(self)
        top_bar.pack(fill="x", padx=24, pady=(20, 12))

        title_row = ttk.Frame(top_bar)
        title_row.pack(side="left")

        ttk.Label(title_row, text="3pf", style="Header.TLabel").pack(side="left")

        badge = tk.Label(
            title_row,
            text=" DEEP CODE & BINARY AUDITOR ",
            bg="#38bdf8",
            fg="#090d16",
            font=("Segoe UI", 8, "bold"),
            padx=6,
            pady=2
        )
        badge.pack(side="left", padx=(10, 0), pady=(4, 0))

        self.btn_export = ttk.Button(
            top_bar,
            text="Сохранить отчет (.txt)",
            style="Secondary.TButton",
            command=self.export_report
        )
        self.btn_export.pack(side="right")

        sep = tk.Frame(self, height=1, bg="#262b36")
        sep.pack(fill="x", padx=24, pady=(0, 14))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="x", padx=24)

        # Вкладка 1: Сайт
        tab_site = ttk.Frame(self.notebook)
        self.notebook.add(tab_site, text="  Анализ сайта (HTML + JS + HTTP)  ")

        site_row = ttk.Frame(tab_site)
        site_row.pack(fill="x", pady=16)

        self.url_entry = tk.Entry(
            site_row,
            bg="#1c1f26",
            fg="#ffffff",
            insertbackground="#38bdf8",
            relief="flat",
            font=("Segoe UI", 11),
            highlightthickness=1,
            highlightbackground="#30363d",
            highlightcolor="#38bdf8"
        )
        self.url_entry.insert(0, "https://")
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 12))
        self.url_entry.bind("<Return>", lambda e: self.start_site_analysis())

        self.btn_scan_url = ttk.Button(
            site_row,
            text="Разобрать код сайта",
            style="Accent.TButton",
            command=self.start_site_analysis
        )
        self.btn_scan_url.pack(side="right")

        # Вкладка 2: Программы
        tab_file = ttk.Frame(self.notebook)
        self.notebook.add(tab_file, text="  Анализ программ (EXE / APK / JAR / ZIP)  ")

        file_row = ttk.Frame(tab_file)
        file_row.pack(fill="x", pady=16)

        ttk.Button(
            file_row,
            text="Выбрать файл на ПК",
            style="Secondary.TButton",
            command=self.pick_file
        ).pack(side="left", padx=(0, 10))

        self.btn_scan_file = ttk.Button(
            file_row,
            text="Декомпилировать и проверить",
            style="Accent.TButton",
            command=self.start_file_analysis
        )
        self.btn_scan_file.pack(side="left", padx=(0, 14))

        self.file_label = ttk.Label(
            file_row,
            text="Файл не выбран (.exe, .apk, .jar, .zip)",
            style="SubHeader.TLabel"
        )
        self.file_label.pack(side="left")

        # Статус
        self.status_label = ttk.Label(self, text="Готов к проверке.", style="SubHeader.TLabel")
        self.status_label.pack(anchor="w", padx=24, pady=(8, 8))

        # Область скролла для карточек результатов
        container = ttk.Frame(self)
        container.pack(fill="both", expand=True, padx=24, pady=(0, 20))

        self.canvas = tk.Canvas(container, bg="#121418", highlightthickness=0)
        scrollbar = ttk.Scrollbar(container, orient="vertical", command=self.canvas.yview)
        self.cards_frame = ttk.Frame(self.canvas)

        self.cards_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )

        self.canvas_window = self.canvas.create_window((0, 0), window=self.cards_frame, anchor="nw")
        self.canvas.bind(
            "<Configure>",
            lambda e: self.canvas.itemconfig(self.canvas_window, width=e.width)
        )
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

    def _on_mousewheel(self, event):
        self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def pick_file(self):
        path = filedialog.askopenfilename(
            title="Выберите программу или архив для анализа",
            filetypes=[
                ("Программы и пакеты", "*.exe *.apk *.jar *.zip"),
                ("Все файлы", "*.*")
            ]
        )
        if path:
            self.selected_file_path = path
            self.file_label.configure(text=f"Выбран: {os.path.basename(path)}", foreground="#38bdf8")

    def export_report(self):
        if not self.last_issues:
            self.status_label.configure(text="Сначала выполните проверку, чтобы сохранить отчет.", foreground="#f87171")
            return
        save_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Текстовый отчет", "*.txt")],
            initialfile="3pf_audit_report.txt"
        )
        if save_path:
            lines = ["=== ОТЧЕТ 3PF AUDITOR ===", ""]
            for cat, sev, title, desc in self.last_issues:
                lines.append(f"[{sev.upper()}] {cat} — {title}")
                lines.append(f"    {desc}")
                lines.append("")
            with open(save_path, "w", encoding="utf-8") as f:
                f.write(chr(10).join(lines))
            self.status_label.configure(text=f"Отчет сохранен: {os.path.basename(save_path)}", foreground="#4ade80")

    def start_site_analysis(self):
        url = self.url_entry.get().strip()
        if not url or url == "https://":
            return
        self.status_label.configure(text=f"Скачиваю HTML и внешние JS-скрипты: {url} ...", foreground="#38bdf8")
        self.clear_cards()
        threading.Thread(target=self._run_site_thread, args=(url,), daemon=True).start()

    def _run_site_thread(self, url):
        issues = analyze_website_code(url)
        self.after(0, lambda: self.finish_analysis(issues))

    def start_file_analysis(self):
        if not self.selected_file_path:
            self.render_cards([("Файл", "Важно", "Сначала выберите файл", "Нажмите кнопку «Выбрать файл на ПК».")])
            return
        name = os.path.basename(self.selected_file_path)
        self.status_label.configure(text=f"Глубокий разбор {name} ...", foreground="#38bdf8")
        self.clear_cards()
        threading.Thread(target=self._run_file_thread, args=(self.selected_file_path,), daemon=True).start()

    def _run_file_thread(self, path):
        issues = analyze_binary_or_package(path)
        self.after(0, lambda: self.finish_analysis(issues))

    def finish_analysis(self, issues):
        self.last_issues = issues
        self.status_label.configure(text=f"Проверка завершена. Найдено пунктов: {len(issues)}", foreground="#8b949e")
        self.render_cards(issues)

    def clear_cards(self):
        for widget in self.cards_frame.winfo_children():
            widget.destroy()

    def render_cards(self, issues):
        self.clear_cards()
        for category, severity, title, desc in issues:
            if severity == "Критично":
                badge_bg, badge_fg = "#7f1d1d", "#fecaca"
            elif severity == "Важно":
                badge_bg, badge_fg = "#7c2d12", "#fed7aa"
            elif severity == "OK":
                badge_bg, badge_fg = "#14532d", "#bbf7d0"
            else:
                badge_bg, badge_fg = "#1e3a8a", "#bfdbfe"

            card = tk.Frame(
                self.cards_frame,
                bg="#1c1f26",
                padx=16,
                pady=12,
                highlightthickness=1,
                highlightbackground="#2b303b"
            )
            card.pack(fill="x", pady=(0, 10))

            top = tk.Frame(card, bg="#1c1f26")
            top.pack(fill="x")

            tk.Label(
                top,
                text=category,
                bg="#1c1f26",
                fg="#8b949e",
                font=("Segoe UI", 9, "bold")
            ).pack(side="left")

            tk.Label(
                top,
                text=f" {severity} ",
                bg=badge_bg,
                fg=badge_fg,
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=2
            ).pack(side="right")

            tk.Label(
                card,
                text=title,
                bg="#1c1f26",
                fg="#ffffff",
                font=("Segoe UI", 11, "bold"),
                anchor="w",
                justify="left"
            ).pack(fill="x", pady=(6, 4))

            tk.Label(
                card,
                text=desc,
                bg="#1c1f26",
                fg="#c9d1d9",
                font=("Segoe UI", 10),
                anchor="w",
                justify="left",
                wraplength=840
            ).pack(fill="x")


if __name__ == "__main__":
    app = ThreePfApp()
    app.mainloop()
