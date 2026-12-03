"""Динамічний аналіз: запуск сервісу під монітором подій аудиту Python (PEP 578).
Монітор записує у журнал небезпечні дії, які сервіс виконує під час роботи:
запуск процесів, os.system, десеріалізацію pickle, динамічне виконання коду, шляхи з «..», mktemp.
Використання: python dynamic/monitored_run.py app_vulnerable.py [--port 8000]
"""
import os
import runpy
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = sys.argv[1]
LOG = os.path.join(ROOT, "logs", "runtime_" + os.path.splitext(os.path.basename(APP))[0] + ".log")
os.makedirs(os.path.dirname(LOG), exist_ok=True)
_busy = threading.local()
_out = open(LOG, "w", encoding="utf-8", buffering=1)  # noqa: SIM115 - файл живе до кінця процесу


def emit(kind, detail):
    _out.write(f"{time.strftime('%H:%M:%S')} [{kind}] {detail}\n")


def hook(event, args):
    if getattr(_busy, "on", False):
        return
    _busy.on = True
    try:
        if event == "subprocess.Popen":
            emit("PROCESS", f"запуск процесу: {args[1]}")
        elif event == "os.system":
            emit("PROCESS", f"os.system: {args[0]}")
        elif event == "pickle.find_class":
            emit("DESERIALIZE", f"pickle завантажує клас {args[0]}.{args[1]}")
        elif event == "compile" and args[1] == "<string>":
            src = args[0]
            text = src.decode("utf-8", "replace") if isinstance(src, bytes) else str(src)
            if not text.startswith("lambda _cls"):          # службові namedtuple стандартної бібліотеки
                emit("DYNAMIC-CODE", "compile рядка: " + text[:120])
        elif event == "tempfile.mktemp":
            emit("TEMPFILE", f"небезпечний tempfile.mktemp: {args[0]}")
        elif event == "open" and isinstance(args[0], str) and ".." in args[0]:
            emit("PATH", f"open зі шляхом, що містить '..': {args[0]}")
    finally:
        _busy.on = False


sys.addaudithook(hook)
emit("START", f"монітор підключено до {APP}")
sys.argv = sys.argv[1:]
runpy.run_path(os.path.join(ROOT, APP), run_name="__main__")
