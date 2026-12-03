# vuln-analysis-lab8

Навчальний проєкт для лабораторної роботи № 8 «Аналіз та виявлення вразливостей у коді». Власний HTTP-сервіс «Нотатки» на Python (лише стандартна бібліотека) у двох версіях:

- `app_vulnerable.py` — навмисно вразлива версія (НЕ запускати поза навчальним середовищем);
- `app_fixed.py` — виправлена версія.

## Структура
```
app_vulnerable.py     вразливий сервіс
app_fixed.py          виправлений сервіс
bandit.yaml           профіль Bandit
.pylintrc             профіль Pylint
compare_findings.py   порівняння журналів Bandit до/після
dynamic/              динамічний аналіз: monitored_run.py (монітор подій аудиту), exploit_tests.py (атаки і штатні перевірки)
files/welcome.txt     дозволений каталог нотаток
secret.txt            файл поза каталогом нотаток (ціль path traversal)
logs/                 журнали аналізу
```

## Інструкція з запуску
Потрібен Python 3.10+.
```bash
python3 -m venv venv && source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt                          # bandit, pylint
mkdir -p logs

python app_vulnerable.py --port 8000                     # вразлива версія, 0.0.0.0:8000
ADMIN_PASSWORD='Fixed#Pass1' python app_fixed.py --port 8001   # виправлена, 127.0.0.1:8001
```
Ендпоінти: `GET /login?username=&password=`, `GET /ping?host=`, `GET /notes?name=`, `GET /calc?expr=`, `GET /report?title=`, `GET /admin`, `POST /import`.
Користувачі: `admin` (пароль у вразливій версії `admin123`, у виправленій — з `ADMIN_PASSWORD` або випадковий, виводиться при запуску), `alice` / `alice-pass`.

## Статичний аналіз (Bandit, Pylint)
```bash
bandit -c bandit.yaml -r app_vulnerable.py -f txt  -o logs/static_before.txt
bandit -c bandit.yaml -r app_vulnerable.py -f json -o logs/static_before.json
pylint app_vulnerable.py > logs/pylint_before.txt
# після виправлення
bandit -c bandit.yaml -r app_fixed.py -f txt  -o logs/static_after.txt
bandit -c bandit.yaml -r app_fixed.py -f json -o logs/static_after.json
pylint app_fixed.py > logs/pylint_after.txt
python compare_findings.py
```

## Динамічний аналіз
Сервіс запускається під монітором подій аудиту Python (PEP 578), який записує в `logs/runtime_*.log` запуск процесів, `os.system`, десеріалізацію `pickle`, динамічне виконання коду, шляхи з `..` та `tempfile.mktemp`. Паралельно `exploit_tests.py` виконує штатні запити та атаки.
```bash
python dynamic/monitored_run.py app_vulnerable.py --port 8000 &
python dynamic/exploit_tests.py http://127.0.0.1:8000 > logs/dynamic_before.txt
ADMIN_PASSWORD='Fixed#Pass1' python dynamic/monitored_run.py app_fixed.py --port 8001 &
python dynamic/exploit_tests.py http://127.0.0.1:8001 --admin-password 'Fixed#Pass1' > logs/dynamic_after.txt
```
Valgrind для Python-коду не застосовується (він призначений для C/C++), тому як засіб динамічного аналізу використано аудит-хуки інтерпретатора й активні тести експлуатації.

## Знайдені вразливості та виправлення
| № | Вразливість | Ендпоінт | Виправлення в `app_fixed.py` |
|---|---|---|---|
| 1 | SQL-ін'єкція | /login | параметризований запит (`WHERE username = ?`) |
| 2 | Слабке хешування MD5 | /login | PBKDF2-HMAC-SHA256 (200 000 ітерацій), сіль, `hmac.compare_digest` |
| 3 | Жорстко закодовані пароль і ключ | — | пароль із `ADMIN_PASSWORD` або випадковий (`secrets`), ключ не повертається клієнту |
| 4 | Command injection (`shell=True`) | /ping | список аргументів без shell, перевірка хоста регулярним виразом, таймаут |
| 5 | Path traversal | /notes | перевірка імені та `realpath` + `commonpath` |
| 6 | Небезпечна десеріалізація `pickle` (RCE) | /import | лише JSON |
| 7 | `eval()` на вході користувача (RCE) | /calc | безпечний обчислювач на `ast` (лише числа та + − * /) |
| 8 | Передбачуваний токен (`random`) | /login | `secrets.token_urlsafe` |
| 9 | Небезпечний `tempfile.mktemp` | /report | `NamedTemporaryFile` |
| 10 | Авторизація через `assert` і параметр клієнта | /admin | перевірка серверної сесії за токеном, 403 |
| 11 | Витік traceback клієнту | усі | загальна відповідь, деталі лише в журнал |
| 12 | Прив'язка до 0.0.0.0 | — | за замовчуванням 127.0.0.1, `--host` задається явно |
