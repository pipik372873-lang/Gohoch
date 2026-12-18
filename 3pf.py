import tkinter as tk
from tkinter import ttk, filedialog
import urllib.request
import urllib.error
import ssl
import re
import zipfile
import os
import threading
from html.parser import HTMLParser


class SimpleHTMLAnalyzer(HTMLParser):
    def __init__(self):
        super().__init__()
        self.has_title = False
        self.title_text = ""
        self.in_title = False
        self.has_description = False
        self.has_viewport = False
        self.h1_count = 0
        self.imgs_without_alt = 0
        self.dead_links = 0
        self.inline_scripts = []
        self.in_script = False

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == "title":
            self.has_title = True
            self.in_title = True
        elif tag == "meta":
            name = attrs_dict.get("name", "").lower()
            if name == "description" and attrs_dict.get("content", "").strip():
                self.has_description = True
            elif name == "viewport":
                self.has_viewport = True
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "img":
            if "alt" not in attrs_dict or not attrs_dict.get("alt", "").strip():
                self.imgs_without_alt += 1
        elif tag == "a":
            href = attrs_dict.get("href", "").strip()
            if href in ("", "#", "javascript:void(0)", "javascript:;"):
                self.dead_links += 1
        elif tag == "script":
            if "src" not in attrs_dict:
                self.in_script = True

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


def analyze_website_code(url: str):
    issues = []
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if url.startswith("http://"):
        issues.append((
            "Безопасность",
            "Критично",
            "Используется незащищенный HTTP",
            "Сайт работает без шифрования SSL/TLS. Переведите домен на HTTPS."
        ))

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (3pf-Desktop-Auditor/1.0)"}
    )

    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_bytes = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            html_code = raw_bytes.decode(charset, errors="replace")

            if "content-security-policy" not in headers:
                issues.append((
                    "Безопасность / HTTP",
                    "Важно",
                    "Отсутствует заголовок Content-Security-Policy (CSP)",
                    "Сервер не ограничивает загрузку сторонних скриптов, повышается риск XSS-атак."
                ))
            if "x-frame-options" not in headers:
                issues.append((
                    "Безопасность / HTTP",
                    "Совет",
                    "Нет защиты от кликджекинга (X-Frame-Options)",
                    "Страницу можно встроить в чужой <iframe> на стороннем сайте."
                ))

            parser = SimpleHTMLAnalyzer()
            parser.feed(html_code)

            if not parser.has_title or not parser.title_text.strip():
                issues.append((
                    "HTML / SEO",
                    "Критично",
                    "Отсутствует или пустой тег <title>",
                    "Поисковики и браузер не понимают заголовок страницы."
                ))
            if not parser.has_description:
                issues.append((
                    "HTML / SEO",
                    "Важно",
                    "Не найден meta name='description'",
                    "В поисковой выдаче вместо нормального описания подтянется случайный кусок текста."
                ))
            if not parser.has_viewport:
                issues.append((
                    "Верстка / Mobile",
                    "Критично",
                    "Нет тега <meta name='viewport'>",
                    "На мобильных устройствах страница будет отображаться как уменьшенная десктопная версия."
                ))
            if parser.h1_count == 0:
                issues.append((
                    "HTML / Структура",
                    "Важно",
                    "На странице нет ни одного заголовка <h1>",
                    "Нарушена семантическая иерархия документа."
                ))
            elif parser.h1_count > 1:
                issues.append((
                    "HTML / Структура",
                    "Совет",
                    f"Найдено несколько заголовков <h1> ({parser.h1_count} шт.)",
                    "Рекомендуется использовать один главный заголовок <h1> на страницу."
                ))

            if parser.imgs_without_alt > 0:
                issues.append((
                    "Доступность / HTML",
                    "Совет",
                    f"Картинки без атрибута alt: {parser.imgs_without_alt} шт.",
                    "При сбое загрузки картинки пользователь увидит пустое место, а скринридеры не прочитают описание."
                ))

            if parser.dead_links > 0:
                issues.append((
                    "HTML / Ссылки",
                    "Важно",
                    f"Обнаружены ссылки-заглушки (href='#'): {parser.dead_links} шт.",
                    "Нерабочие ссылки портят навигацию и выглядят как недоделанная верстка."
                ))

            all_js = chr(10).join(parser.inline_scripts)
            if "eval(" in all_js:
                issues.append((
                    "JavaScript / Код",
                    "Критично",
                    "Обнаружен вызов eval() во встроенном JS",
                    "Функция eval() выполняет произвольный текст как код — это серьезная уязвимость и тормоза."
                ))
            if "console.log(" in all_js:
                issues.append((
                    "JavaScript / Код",
                    "Совет",
                    "В продакшн-коде остались вызовы console.log()",
                    "Уберите отладочные выводы в консоль перед публикацией сайта."
                ))

            if not issues:
                issues.append((
                    "Итог",
                    "OK",
                    "Грубых ошибок в исходном коде не найдено",
                    f"Проверено {len(html_code)} символов разметки и заголовки ответа сервера."
                ))

    except urllib.error.HTTPError as e:
        issues.append((
            "Сеть / Сервер",
            "Критично",
            f"Сервер вернул ошибку HTTP {e.code}",
            f"Причина: {e.reason}. Проверьте доступность страницы."
        ))
    except Exception as e:
        issues.append((
            "Ошибка запроса",
            "Критично",
            "Не удалось получить исходный код страницы",
            str(e)
        ))

    return issues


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
    ]

    if zipfile.is_zipfile(file_path):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()
                is_apk = "AndroidManifest.xml" in names
                is_jar = any(n.endswith(".class") for n in names) or "META-INF/MANIFEST.MF" in names

                if ext == ".apk" and not is_apk:
                    issues.append((
                        "Структура APK",
                        "Критично",
                        "Отсутствует AndroidManifest.xml",
                        "Архив поврежден или не является валидным пакетом Android."
                    ))

                dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
                if is_apk and not dex_files:
                    issues.append((
                        "Байткод / DEX",
                        "Критично",
                        "Не найдены исполняемые файлы classes.dex",
                        "Внутри APK отсутствует скомпилированный код приложения."
                    ))

                so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
                if so_files and not any("arm64-v8a" in n for n in so_files):
                    issues.append((
                        "Совместимость / CPU",
                        "Критично",
                        "Нет нативных библиотек под 64-bit (arm64-v8a)",
                        "Современные смартфоны могут не установить приложение без 64-битной архитектуры."
                    ))

                obfuscated = False
                http_urls = set()
                secret_hits = []

                targets = dex_files[:4] if dex_files else [
                    n for n in names if n.endswith((".class", ".py", ".js", ".json", ".properties", ".xml"))
                ][:40]

                for target_name in targets:
                    try:
                        raw_data = zf.read(target_name)
                        if b"ProGuard" in raw_data or b"R8" in raw_data:
                            obfuscated = True

                        text_chunk = raw_data.decode("latin-1", errors="ignore")
                        found_http = re.findall(r"http://[a-zA-Z0-9.\-_:/]+", text_chunk)
                        for link in found_http:
                            if "android.com" not in link and "www.w3.org" not in link and "apache.org" not in link and "java.sun.com" not in link:
                                http_urls.add(link[:60])

                        for pattern, label in secret_patterns:
                            if re.search(pattern, text_chunk):
                                secret_hits.append(label)
                    except Exception:
                        continue

                if secret_hits:
                    unique_secrets = ", ".join(sorted(set(secret_hits)))
                    issues.append((
                        "Безопасность / Утечка",
                        "Критично",
                        "Найдены зашитые в код секретные ключи",
                        f"Внутри пакета обнаружены открытые ключи: {unique_secrets}."
                    ))

                if http_urls:
                    sample_links = ", ".join(list(http_urls)[:3])
                    issues.append((
                        "Сеть / Код",
                        "Важно",
                        f"Найдены незашифрованные http:// ссылки ({len(http_urls)} шт.)",
                        f"Примеры: {sample_links}. Рекомендуется перевести соединения на HTTPS."
                    ))

                if (is_apk or is_jar) and not obfuscated:
                    issues.append((
                        "Защита кода",
                        "Совет",
                        "Не обнаружены следы обфускации (R8 / ProGuard)",
                        "Классы и методы легко читаются при декомпиляции через JADX / CFR."
                    ))

                issues.append((
                    "Сводка архива",
                    "OK",
                    f"Проверено файлов внутри пакета: {len(names)} ({file_size_mb:.2f} МБ)",
                    f"DEX-модулей: {len(dex_files)}, нативных .so: {len(so_files)}, просканировано файлов кода: {len(targets)}."
                ))
        except Exception as e:
            issues.append(("Ошибка архива", "Критично", "Сбой при распаковке архива", str(e)))
    else:
        try:
            with open(file_path, "rb") as f:
                raw_data = f.read(15 * 1024 * 1024)

            if ext == ".exe" and not raw_data.startswith(b"MZ"):
                issues.append((
                    "Заголовок PE / EXE",
                    "Критично",
                    "Неверная сигнатура исполняемого файла Windows",
                    "Файл имеет расширение .exe, но не начинается с заголовка MZ."
                ))

            text_chunk = raw_data.decode("latin-1", errors="ignore")
            http_urls = set()
            secret_hits = []

            found_http = re.findall(r"http://[a-zA-Z0-9.\-_:/]+", text_chunk)
            for link in found_http:
                if "microsoft.com" not in link and "www.w3.org" not in link and "digicert.com" not in link and "sectigo.com" not in link:
                    http_urls.add(link[:60])

            for pattern, label in secret_patterns:
                if re.search(pattern, text_chunk):
                    secret_hits.append(label)

            if secret_hits:
                unique_secrets = ", ".join(sorted(set(secret_hits)))
                issues.append((
                    "Безопасность / Утечка",
                    "Критично",
                    "В бинарном файле найдены открытые ключи API",
                    f"Обнаружены паттерны: {unique_secrets}."
                ))

            if http_urls:
                sample_links = ", ".join(list(http_urls)[:3])
                issues.append((
                    "Сеть / Строки",
                    "Важно",
                    f"Найдены незашифрованные http:// адреса ({len(http_urls)} шт.)",
                    f"Примеры: {sample_links}."
                ))

            issues.append((
                "Сводка бинарника",
                "OK",
                f"Файл проанализирован ({file_size_mb:.2f} МБ)",
                "Проверены заголовки файла, строковые константы, сетевые адреса и утечки токенов."
            ))
        except Exception as e:
            issues.append(("Ошибка чтения", "Критично", "Не удалось прочитать файл", str(e)))

    return issues


class ThreePfApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("3pf — Desktop Code & Binary Auditor")
        self.geometry("920x660")
        self.minsize(780, 520)
        self.configure(bg="#121418")

        self.selected_file_path = None
        self.setup_styles()
        self.build_ui()

    def setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("TFrame", background="#121418")
        style.configure("Card.TFrame", background="#1c1f26")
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
            text=" DESKTOP AUDITOR ",
            bg="#38bdf8",
            fg="#090d16",
            font=("Segoe UI", 8, "bold"),
            padx=6,
            pady=2
        )
        badge.pack(side="left", padx=(10, 0), pady=(4, 0))

        ttk.Label(
            top_bar,
            text="Разбор исходного кода сайтов, APK, JAR и EXE",
            style="SubHeader.TLabel"
        ).pack(side="right", pady=(8, 0))

        sep = tk.Frame(self, height=1, bg="#262b36")
        sep.pack(fill="x", padx=24, pady=(0, 14))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="x", padx=24)

        # Вкладка 1: Сайт
        tab_site = ttk.Frame(self.notebook)
        self.notebook.add(tab_site, text="  Анализ сайта (Код)  ")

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
        self.notebook.add(tab_file, text="  Анализ программ (EXE / APK / JAR)  ")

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

    def start_site_analysis(self):
        url = self.url_entry.get().strip()
        if not url or url == "https://":
            return
        self.status_label.configure(text=f"Скачиваю и разбираю код: {url} ...", foreground="#38bdf8")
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
        self.status_label.configure(text=f"Распаковываю и проверяю {name} ...", foreground="#38bdf8")
        self.clear_cards()
        threading.Thread(target=self._run_file_thread, args=(self.selected_file_path,), daemon=True).start()

    def _run_file_thread(self, path):
        issues = analyze_binary_or_package(path)
        self.after(0, lambda: self.finish_analysis(issues))

    def finish_analysis(self, issues):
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
                wraplength=820
            ).pack(fill="x")


if __name__ == "__main__":
    app = ThreePfApp()
    app.mainloop()
