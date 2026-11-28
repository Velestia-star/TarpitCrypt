#!/usr/bin/env python3
"""TarpitCrypt · 正常双击即用 + 反 AI 逆向成本陷阱。

流程：拖入程序包 → 设置假包 / 诱饵 → 选启动器 → 生成 exe。
分发后双击直接运行（无口令）；调试器或自动化破解工具才会撞进陷阱。

依赖：Python 3.11+ / tkinter / argon2-cffi / cryptography；
构建原生启动器需 Go 1.22+（缺失时回退 PyInstaller）。
"""

from __future__ import annotations

import ctypes
import math
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
import traceback
from pathlib import Path
from tkinter import filedialog, font, messagebox, scrolledtext, ttk

# 源码运行时确保同目录模块可导入（不受 cwd / PYTHONSAFEPATH 影响）
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


def _asset(name: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", _HERE))
    return base / "assets" / name

try:
    import runtime_pack as rpk
except ImportError:
    rpk = None  # main() 给出友好提示

APP_TITLE = "TarpitCrypt 程序加固工具"
ACCENT = "#2F6FED"
ACCENT_DARK = "#1D4ED8"
BG = "#F4F7FC"
CARD = "#FFFFFF"
TEXT = "#111827"
MUTED = "#6B7280"
BORDER = "#E3E9F3"
SOFT = "#EDF2FB"
LOG_BG = "#0B1220"
LOG_FG = "#C7D2E0"
SUCCESS = "#10B981"
UI_FONT = "Microsoft YaHei UI"


def _open_dir(path: Path) -> None:
    if os.name == "nt":
        os.startfile(str(path))  # noqa: S606
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def _enable_dpi() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        _enable_dpi()
        self.title(APP_TITLE)
        self.geometry("1000x960")
        self.minsize(900, 800)
        self.configure(bg=BG)
        try:
            self.iconbitmap(str(_asset("TarpitCrypt.ico")))
        except Exception:
            pass
        try:
            self._app_icon = tk.PhotoImage(file=str(_asset("icon64.png")))
            self.iconphoto(True, self._app_icon)
        except Exception:
            self._app_icon = None
        try:
            ttk.Style().theme_use("clam")
        except tk.TclError:
            pass
        font.nametofont("TkDefaultFont").configure(family=UI_FONT, size=10)

        self.q: queue.Queue = queue.Queue()
        self.busy = False
        self.src = tk.StringVar()
        self.out = tk.StringVar()
        self.entry = tk.StringVar()
        self.exclude_defaults = tk.BooleanVar(value=True)
        self.pkg_info = tk.StringVar()
        self.decoys = tk.StringVar(value="12")
        self.farm_mb = tk.StringVar(value="8")
        self.trap_profile = tk.StringVar(value="标准")
        self.guard = tk.BooleanVar(value=True)
        self.native = tk.BooleanVar(value=True)
        self.runner = tk.StringVar()
        self.status = tk.StringVar(value="就绪")
        self.hint = tk.StringVar()
        self._entry_token = 0
        self._info_token = 0

        self._build()
        self._update_hint()
        self.after(150, self._poll_drop)
        self._dash_offset = 0
        self._pulse_phase = 0.0
        try:
            self.attributes("-alpha", 0.0)
            self.after(40, self._fade_in)
        except tk.TclError:
            pass
        self.after(120, self._animate_drop)
        self.after(80, self._pulse)

    # ---------------- UI ----------------
    def _build(self) -> None:
        s = ttk.Style()
        s.configure(".", background=BG, foreground=TEXT, font=(UI_FONT, 10))
        s.configure("Card.TFrame", background=CARD)
        s.configure("Card.TLabel", background=CARD, foreground=TEXT)
        s.configure("CardTitle.TLabel", background=CARD, foreground=TEXT,
                    font=(UI_FONT, 10, "bold"))
        s.configure("Muted.TLabel", background=CARD, foreground=MUTED,
                    font=(UI_FONT, 9))
        s.configure("Hint.TLabel", background=CARD, foreground=MUTED,
                    font=(UI_FONT, 9))
        s.configure("Status.TLabel", background=SOFT, foreground=MUTED,
                    font=(UI_FONT, 9))
        s.configure("TButton", padding=(12, 6), background=CARD,
                    foreground=TEXT, bordercolor=BORDER,
                    font=(UI_FONT, 10))
        s.map("TButton",
              background=[("active", SOFT), ("disabled", "#F3F4F6")],
              foreground=[("disabled", "#9CA3AF")])
        s.configure("Accent.TButton", padding=(18, 12), background=ACCENT,
                    foreground="#FFFFFF", bordercolor=ACCENT,
                    font=(UI_FONT, 11, "bold"))
        s.map("Accent.TButton",
              background=[("active", ACCENT_DARK), ("disabled", "#A5B4FC")],
              foreground=[("disabled", "#FFFFFF")])
        s.configure("TCheckbutton", background=CARD, foreground=TEXT,
                    font=(UI_FONT, 10))
        s.map("TCheckbutton", background=[("active", CARD)])
        s.configure("TEntry", fieldbackground=CARD, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER, padding=6)
        s.configure("TCombobox", fieldbackground=CARD, background=CARD,
                    bordercolor=BORDER, arrowcolor=TEXT, padding=5)
        s.configure("TSpinbox", fieldbackground=CARD, bordercolor=BORDER,
                    arrowcolor=TEXT, padding=5)
        s.configure("Thin.Horizontal.TProgressbar", troughcolor=CARD,
                    background=ACCENT, bordercolor=CARD,
                    lightcolor=ACCENT, darkcolor=ACCENT, thickness=4)

        statusbar = tk.Frame(self, bg=SOFT, height=36)
        statusbar.pack(fill="x", side="bottom")
        statusbar.pack_propagate(False)
        self._dot = tk.Canvas(statusbar, width=12, height=12, bg=SOFT,
                              highlightthickness=0)
        self._dot.pack(side="left", padx=(18, 6), pady=10)
        ttk.Label(statusbar, textvariable=self.status,
                  style="Status.TLabel").pack(side="left")
        ttk.Label(statusbar,
                  text="只放大逆向成本 · 不联网 · 不破坏主机",
                  style="Status.TLabel").pack(side="right", padx=(0, 18))

        page = tk.Frame(self, bg=BG)
        page.pack(fill="both", expand=True, padx=22, pady=12)

        header = tk.Frame(page, bg=BG)
        header.pack(fill="x", pady=(0, 10))
        if self._app_icon is not None:
            self._logo_img = self._app_icon.subsample(2, 2)
            tk.Label(header, image=self._logo_img, bg=BG).pack(
                side="left", padx=(0, 10))
        else:
            logo = tk.Canvas(header, width=36, height=36, bg=BG,
                             highlightthickness=0)
            logo.create_oval(2, 2, 34, 34, fill=ACCENT, outline="")
            logo.create_text(18, 18, text="T", fill="#FFFFFF",
                             font=(UI_FONT, 15, "bold"))
            logo.pack(side="left", padx=(0, 10))
        tk.Label(header, text="TarpitCrypt", bg=BG, fg=TEXT,
                 font=(UI_FONT, 19, "bold")).pack(side="left")
        tk.Label(header, text="  程序加固工具 · 正常双击即用", bg=BG,
                 fg=MUTED, font=(UI_FONT, 10)).pack(side="left", pady=(7, 0))
        tk.Label(header, text=" 离线 · 无口令 ", bg="#E7EFFC", fg="#3B5BDB",
                 font=(UI_FONT, 9)).pack(side="right", pady=(6, 0))

        drop_card = tk.Frame(page, bg=CARD, highlightbackground=BORDER,
                             highlightthickness=1)
        drop_card.pack(fill="x", pady=(0, 8))
        drop_head = tk.Frame(drop_card, bg=CARD)
        drop_head.pack(fill="x", padx=16, pady=(10, 0))
        tk.Label(drop_head, text="拖放区", bg=CARD, fg=TEXT,
                 font=(UI_FONT, 10, "bold")).pack(side="left")
        tk.Label(drop_head, text="拖到窗口任意位置都可以", bg=CARD, fg=MUTED,
                 font=(UI_FONT, 9)).pack(side="left", padx=(8, 0))
        self._drop_canvas = tk.Canvas(drop_card, height=84, bg=CARD,
                                      highlightthickness=0)
        self._drop_canvas.pack(fill="x", padx=16, pady=(6, 0))
        self._drop_canvas.bind("<Configure>", self._draw_drop)
        pick = tk.Frame(drop_card, bg=CARD)
        pick.pack(fill="x", padx=16, pady=(8, 12))
        ttk.Button(pick, text="选择文件",
                   command=lambda: self._pick(False)).pack(side="left")
        ttk.Button(pick, text="选择文件夹",
                   command=lambda: self._pick(True)).pack(side="left", padx=8)
        ttk.Label(pick, textvariable=self.src, style="Hint.TLabel",
                  wraplength=640).pack(side="left", padx=10)

        pkg = self._card(page, "程序包")
        prow = ttk.Frame(pkg, style="Card.TFrame")
        prow.pack(fill="x")
        ttk.Label(prow, text="入口程序", style="Muted.TLabel").pack(side="left")
        self.entry_combo = ttk.Combobox(
            prow, textvariable=self.entry, width=44, state="readonly", values=[])
        self.entry_combo.pack(side="left", padx=(8, 8))
        ttk.Button(prow, text="重新扫描",
                   command=self._refresh_entries).pack(side="left")
        ttk.Checkbutton(prow, text="排除 .git / 缓存 / 日志 / .env",
                        variable=self.exclude_defaults,
                        command=self._update_pkg_info).pack(side="left", padx=(14, 0))
        ttk.Label(pkg, textvariable=self.pkg_info, style="Hint.TLabel",
                  wraplength=860).pack(fill="x", pady=(8, 0))

        opts = self._card(page, "陷阱设置（正常使用零打扰）")
        row = ttk.Frame(opts, style="Card.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="假包数量", style="Muted.TLabel").pack(side="left")
        ttk.Spinbox(row, from_=0, to=64, width=5, textvariable=self.decoys,
                    command=self._update_hint).pack(side="left", padx=(6, 16))
        ttk.Label(row, text="诱饵源码", style="Muted.TLabel").pack(side="left")
        ttk.Spinbox(row, from_=0, to=64, width=5, textvariable=self.farm_mb,
                    command=self._update_hint).pack(side="left", padx=(6, 4))
        ttk.Label(row, text="MB", style="Muted.TLabel").pack(side="left", padx=(0, 16))
        ttk.Label(row, text="陷阱强度", style="Muted.TLabel").pack(side="left")
        ttk.Combobox(row, textvariable=self.trap_profile, width=6,
                     state="readonly", values=["标准", "激进"],
                     ).pack(side="left", padx=(6, 0))

        row2 = ttk.Frame(opts, style="Card.TFrame")
        row2.pack(fill="x", pady=(8, 0))
        ttk.Checkbutton(row2, text="反调试 / 分析环境诱饵",
                        variable=self.guard).pack(side="left")
        ttk.Checkbutton(row2, text="每次构建独立原生启动器（推荐）",
                        variable=self.native).pack(side="left", padx=(14, 0))

        row3 = ttk.Frame(opts, style="Card.TFrame")
        row3.pack(fill="x", pady=(8, 0))
        ttk.Label(row3, text="通用启动器", style="Muted.TLabel").pack(side="left")
        ttk.Entry(row3, textvariable=self.runner, width=42).pack(
            side="left", padx=(8, 6))
        ttk.Button(row3, text="选择",
                   command=self._pick_runner).pack(side="left")
        ttk.Button(row3, text="构建启动器",
                   command=self._build_runner).pack(side="left", padx=(6, 0))

        ttk.Label(opts, textvariable=self.hint, style="Hint.TLabel",
                  wraplength=860).pack(fill="x", pady=(8, 0))

        outcard = self._card(page, "输出")
        outrow = ttk.Frame(outcard, style="Card.TFrame")
        outrow.pack(fill="x")
        ttk.Label(outrow, text="输出 exe", style="Muted.TLabel").pack(side="left")
        ttk.Entry(outrow, textvariable=self.out).pack(
            side="left", fill="x", expand=True, padx=(8, 0))
        bar = ttk.Frame(outcard, style="Card.TFrame")
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="打开输出目录",
                   command=self._open_out).pack(side="left")
        ttk.Label(bar, text="分发只需这个 exe：双击直接运行，不弹口令",
                  style="Hint.TLabel").pack(side="left", padx=12)
        self.go_btn = ttk.Button(bar, text="生成加固 exe",
                                 style="Accent.TButton", command=self._go)
        self.go_btn.pack(side="right")
        self._progress = ttk.Progressbar(
            outcard, mode="determinate", maximum=100, value=0,
            style="Thin.Horizontal.TProgressbar")
        self._progress.pack(fill="x", pady=(10, 0))

        logcard = tk.Frame(page, bg=CARD, highlightbackground=BORDER,
                           highlightthickness=1)
        logcard.pack(fill="both", expand=True)
        loghead = tk.Frame(logcard, bg=CARD)
        loghead.pack(fill="x", padx=16, pady=(10, 0))
        tk.Label(loghead, text="运行日志", bg=CARD, fg=TEXT,
                 font=(UI_FONT, 10, "bold")).pack(side="left")
        self.logw = scrolledtext.ScrolledText(
            logcard, height=5, wrap="word", font=("Consolas", 9),
            bg=LOG_BG, fg=LOG_FG, insertbackground=LOG_FG,
            relief="flat", borderwidth=0, padx=12, pady=10,
            state="disabled")
        self.logw.pack(fill="both", expand=True, padx=12, pady=(8, 12))

    def _card(self, parent, title: str) -> ttk.Frame:
        card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        card.pack(fill="x", pady=(0, 8))
        head = tk.Frame(card, bg=CARD)
        head.pack(fill="x", padx=16, pady=(10, 0))
        tk.Canvas(head, width=3, height=14, bg=ACCENT,
                  highlightthickness=0).pack(side="left", padx=(0, 8))
        tk.Label(head, text=title, bg=CARD, fg=TEXT,
                 font=(UI_FONT, 10, "bold")).pack(side="left")
        body = ttk.Frame(card, style="Card.TFrame")
        body.pack(fill="x", padx=16, pady=(8, 10))
        return body

    def _draw_drop(self, event=None) -> None:
        c = self._drop_canvas
        c.delete("all")
        w = max(c.winfo_width(), 240)
        h = max(c.winfo_height(), 110)
        c.create_rectangle(4, 4, w - 4, h - 4, dash=(6, 4),
                           dashoffset=getattr(self, "_dash_offset", 0),
                           outline=ACCENT, width=2)
        c.create_text(w / 2, h / 2 - 13,
                      text="拖入程序包（文件或整个文件夹）",
                      fill=ACCENT, font=(UI_FONT, 12, "bold"))
        c.create_text(w / 2, h / 2 + 15,
                      text="也可以点下方按钮选择 · 支持任意大小",
                      fill=MUTED, font=(UI_FONT, 9))

    def _fade_in(self, alpha: float = 0.0) -> None:
        try:
            alpha = min(1.0, alpha + 0.12)
            self.attributes("-alpha", alpha)
        except tk.TclError:
            return
        if alpha < 1.0:
            self.after(16, lambda: self._fade_in(alpha))

    def _animate_drop(self) -> None:
        if not self.winfo_exists():
            return
        self._dash_offset = (getattr(self, "_dash_offset", 0) + 1) % 10
        self._draw_drop()
        self.after(120, self._animate_drop)

    def _pulse(self) -> None:
        if not self.winfo_exists():
            return
        self._pulse_phase += 0.28
        r = 4.0 + 1.6 * math.sin(self._pulse_phase)
        self._dot.delete("all")
        self._dot.create_oval(6 - r, 6 - r, 6 + r, 6 + r,
                              fill=SUCCESS, outline="")
        self.after(70, self._pulse)

    def _progress_start(self) -> None:
        try:
            self._progress.configure(mode="indeterminate")
            self._progress.start(12)
        except Exception:
            pass

    def _progress_stop(self) -> None:
        try:
            self._progress.stop()
            self._progress.configure(mode="determinate", value=0)
        except Exception:
            pass

    # ---------------- 交互 ----------------
    def _pick(self, folder: bool) -> None:
        if folder:
            p = filedialog.askdirectory(title="选择程序包文件夹", parent=self)
        else:
            p = filedialog.askopenfilename(title="选择程序包文件", parent=self)
        if p:
            self._set_src(Path(p))

    def _set_src(self, path: Path) -> None:
        self.src.set(str(path))
        self.out.set(str(path.with_name(path.name + "_protected.exe")))
        self.status.set(f"已载入：{path.name}")
        self.entry.set("")
        self._refresh_entries()

    def _excludes(self) -> list[str]:
        if rpk is None:
            return []
        return list(rpk.DEFAULT_EXCLUDES) if self.exclude_defaults.get() else []

    def _refresh_entries(self) -> None:
        raw = self.src.get()
        if not raw or rpk is None:
            return
        path = Path(raw)
        if not path.exists():
            return
        if path.is_file():
            self.entry_combo.configure(values=[path.name], state="disabled")
            self.entry.set(path.name)
            self._update_pkg_info()
            return
        self._entry_token += 1
        token = self._entry_token
        self.status.set("正在扫描入口…")

        def work() -> None:
            err = ""
            try:
                items = rpk.candidate_entries(path)
            except Exception as exc:
                items, err = [], str(exc)
            self.after(0, lambda: self._apply_entries(token, path, items, err))

        threading.Thread(target=work, daemon=True).start()

    def _apply_entries(self, token: int, path: Path,
                       candidates: list[str], err: str) -> None:
        if token != self._entry_token or self.src.get() != str(path):
            return
        if err:
            self._log(f"扫描入口失败：{err}")
        self.entry_combo.configure(values=candidates, state="readonly")
        preferred = ""
        for suffix in rpk.EXEC_SUFFIXES:
            matches = [c for c in candidates
                       if "/" not in c and c.lower().endswith(suffix)]
            if len(matches) == 1:
                preferred = matches[0]
                break
        current = self.entry.get()
        if len(candidates) == 1:
            self.entry.set(candidates[0])
        elif preferred:
            self.entry.set(preferred)
        elif current in candidates:
            self.entry.set(current)
        else:
            self.entry.set("")
        if not candidates:
            self.status.set("未找到入口程序，请检查文件夹")
        elif len(candidates) > 1 and not self.entry.get():
            self.status.set(f"检测到 {len(candidates)} 个入口，请在「入口程序」中选择")
        else:
            self.status.set(f"入口：{self.entry.get()}")
        self._update_pkg_info()

    def _update_pkg_info(self) -> None:
        raw = self.src.get()
        if not raw or rpk is None:
            self.pkg_info.set("")
            return
        path = Path(raw)
        excludes = self._excludes()
        out = self.out.get() or None
        self._info_token += 1
        token = self._info_token
        if path.is_dir():
            self.pkg_info.set("正在统计文件…")

        def work() -> None:
            try:
                info = rpk.scan_package(path, excludes, out)
            except Exception as exc:
                self.after(0, lambda: self._apply_info(token, None, str(exc)))
                return
            self.after(0, lambda: self._apply_info(token, info, ""))

        threading.Thread(target=work, daemon=True).start()

    def _apply_info(self, token: int, info: dict | None, err: str) -> None:
        if token != self._info_token:
            return
        if info is None:
            self.pkg_info.set(f"扫描失败：{err}")
            return
        path = Path(self.src.get() or ".")
        size_mb = info["bytes"] / 1048576
        entry = self.entry.get()
        prefix = (f"将打包 {info['files']} 个文件 / {size_mb:.1f} MB；"
                  f"排除 {info['excluded']} 项")
        if path.is_dir() and not entry:
            self.pkg_info.set(f"{prefix}；请选择入口程序")
        else:
            self.pkg_info.set(f"{prefix}；入口：{entry or path.name}")

    def _pick_runner(self) -> None:
        p = filedialog.askopenfilename(
            title="选择通用启动器 RTPK_Runner.exe", parent=self,
            filetypes=[("启动器", "*.exe"), ("全部", "*.*")])
        if p:
            self.runner.set(p)

    def _build_runner(self) -> None:
        if self.busy:
            return
        self.busy = True
        self.go_btn.configure(state="disabled")
        self._progress_start()
        self.status.set("正在构建通用启动器（首次约 30 秒）…")
        self._log("正在构建通用启动器，请稍候…")

        def finish(rc: int, err: str) -> None:
            self.busy = False
            self.go_btn.configure(state="normal")
            self._progress_stop()
            target = Path(__file__).resolve().parent / "dist" / "RTPK_Runner.exe"
            if rc == 0 and target.is_file():
                self.runner.set(str(target))
                self._log(f"启动器就绪：{target}")
                self.status.set("启动器就绪")
            else:
                self._log(f"构建失败（{rc}）：{err}")
                self.status.set("启动器构建失败")

        def worker() -> None:
            try:
                import build_runner
                rc = build_runner.main()
                self.after(0, lambda: finish(rc, ""))
            except Exception as exc:
                self.after(0, lambda: finish(-1, str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _open_out(self) -> None:
        raw = self.out.get()
        if not raw:
            messagebox.showinfo(APP_TITLE, "还没有生成加固 exe", parent=self)
            return
        target = Path(raw).parent
        if target.exists():
            _open_dir(target)
        else:
            messagebox.showinfo(APP_TITLE, f"输出目录不存在：{target}", parent=self)

    def _update_hint(self) -> None:
        profile = self.trap_profile.get() or "标准"
        try:
            decoys = int(self.decoys.get())
            farm_mb = int(self.farm_mb.get())
        except ValueError:
            decoys, farm_mb = 12, 8
        mem, time_cost, _ = (rpk.TRAP_PROFILES.get(profile)
                             if rpk else (384 * 1024, 3, 2))
        per_pack = mem / 1048576.0 * time_cost * 1.2
        total = per_pack * (decoys + 1 + (2 if farm_mb >= 4 else (1 if farm_mb else 0)))
        self.hint.set(
            f"正常启动约 <1 秒、无口令；每个假包宣称 Argon2 {mem // 1024} MiB × {time_cost}，"
            f"估算单包 ≈ {per_pack:.1f} 秒、全量 ≈ {total:.0f} 秒（诱饵源码另计 token）。")

    def _go(self) -> None:
        if rpk is None:
            messagebox.showerror(APP_TITLE, "缺少 runtime_pack.py，请检查安装目录",
                                 parent=self)
            return
        raw = self.src.get()
        if not raw or not Path(raw).exists():
            messagebox.showwarning(APP_TITLE, "请先选择程序包", parent=self)
            return
        native = self.native.get()
        runner = self.runner.get()
        if not native and (not runner or not Path(runner).is_file()):
            messagebox.showwarning(APP_TITLE,
                                   "请先选择或构建通用启动器 RTPK_Runner.exe",
                                   parent=self)
            return
        try:
            decoys = max(0, min(64, int(self.decoys.get())))
            farm_mb = max(0, min(64, int(self.farm_mb.get())))
        except ValueError:
            messagebox.showwarning(APP_TITLE, "假包数量 / 诱饵体积必须是整数",
                                   parent=self)
            return

        src = Path(raw)
        out = Path(self.out.get() or str(src.with_name(src.name + "_protected.exe")))
        profile = self.trap_profile.get() or "标准"
        guard = self.guard.get()
        excludes = self._excludes()
        entry = self.entry.get().strip()
        if src.is_dir() and not entry:
            messagebox.showwarning(APP_TITLE, "请先在「入口程序」中选择一个入口",
                                   parent=self)
            return
        try:
            if entry:
                entry = rpk.validate_entry(src, entry)
        except rpk.RuntimePackError as exc:
            messagebox.showwarning(APP_TITLE, str(exc), parent=self)
            return

        def job(progress, emit):
            emit("log", f"打包：{src.name}｜入口 {entry or src.name}｜"
                        f"假包 {decoys}｜诱饵 {farm_mb}MB｜"
                        f"强度 {profile}｜反探测 {'开' if guard else '关'}｜"
                        f"{'原生多态' if native else '通用启动器'}")
            if native:
                stats = rpk.build_native_exe(
                    src, out, entry=entry or None, decoys=decoys,
                    farm_mb=farm_mb, trap_profile=profile, guard=guard,
                    excludes=excludes, cb=progress)
                emit("log", f"完成：{out}（{out.stat().st_size:,} 字节）")
            else:
                blob, stats = rpk.build_container(
                    src, entry=entry or None, decoys=decoys, farm_mb=farm_mb,
                    trap_profile=profile, guard=guard,
                    excludes=excludes, out_path=out, cb=progress)
                emit("log", f"容器 {len(blob):,} 字节，正在写入启动器…")
                rpk.embed(runner, blob, out)
                emit("log", f"完成：{out}（{out.stat().st_size:,} 字节）")
            emit("log", f"打包文件 {stats['included_files']} 个 / "
                        f"{stats['included_bytes']:,} 字节；"
                        f"排除 {stats['excluded_items']} 项")
            emit("log", f"真包分片 {stats['core_parts']}｜假包 {stats['decoys']}｜"
                        f"农场包 {stats['farm_packs']}｜"
                        f"单包尝试 ≈ {stats['attack_seconds_per_pack']:.1f}s｜"
                        f"全量 ≈ {stats['attack_seconds_full_pass']:.0f}s")
            emit("log", "双击直接运行，无口令；调试器 / AI Agent 才会进入陷阱。")
            return f"已生成：{out}"

        self._run_async(job)

    # ---------------- 后台与工具 ----------------
    def _log(self, text: str) -> None:
        self.logw.configure(state="normal")
        self.logw.insert("end", text + "\n")
        self.logw.see("end")
        self.logw.configure(state="disabled")

    def _run_async(self, job) -> None:
        if self.busy:
            return
        self.busy = True
        self.go_btn.configure(state="disabled")
        self._progress_start()

        def emit(kind, *args):
            self.q.put((kind, args))

        def progress(done, total, msg):
            emit("progress", done, total, msg)

        def worker() -> None:
            try:
                result = job(progress, emit)
                emit("done", result)
            except Exception as exc:
                emit("error", str(exc), traceback.format_exc())

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self._poll)

    def _poll(self) -> None:
        try:
            while True:
                kind, args = self.q.get_nowait()
                if kind == "log":
                    self._log(args[0])
                elif kind == "progress":
                    done, total, msg = args
                    self.status.set(f"{msg} ({done}/{total})")
                elif kind == "done":
                    self._log(args[0])
                    self.status.set("完成")
                    self.busy = False
                    self.go_btn.configure(state="normal")
                    self._progress_stop()
                elif kind == "error":
                    self._log(f"错误：{args[0]}")
                    self.status.set("失败")
                    self.busy = False
                    self.go_btn.configure(state="normal")
                    self._progress_stop()
                    messagebox.showerror(APP_TITLE, args[0], parent=self)
        except queue.Empty:
            pass
        if self.busy:
            self.after(80, self._poll)

    def _poll_drop(self) -> None:
        drop = getattr(self, "_drop", None)
        if drop:
            drop.refresh()
            drop.consume()
        self.after(120, self._poll_drop)

    def _on_drop(self, paths: list[str]) -> None:
        paths = [p for p in paths if p and Path(p).exists()]
        if not paths:
            return
        if len(paths) > 1:
            self._log(f"拖入 {len(paths)} 项，仅处理第一项：{paths[0]}")
        self._set_src(Path(paths[0]))


def main() -> None:
    app = App()
    if os.environ.get("TARPITCRYPT_NO_DROP") == "1":
        app._log("已禁用原生拖放（TARPITCRYPT_NO_DROP=1）")
    else:
        try:
            from drop_target import NativeDrop
            app._drop = NativeDrop(app, app._on_drop)
            if not app._drop.ok:
                app._log(f"拖放不可用（{app._drop.error}）；请用选择按钮")
        except Exception as exc:
            app._log(f"拖放初始化失败：{exc}")
    app.mainloop()


if __name__ == "__main__":
    main()
