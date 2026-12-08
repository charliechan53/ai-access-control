"""Windows desktop wrapper for AI Access Monitor (Edge WebView2 + browser fallback)."""
import threading
import webbrowser
from pathlib import Path

import cc_trust


def _run_fallback(url: str):
    webbrowser.open(url)
    try:
        import tkinter as tk

        root = tk.Tk()
        root.title("AI Access Monitor")
        root.geometry("420x150")
        root.resizable(False, False)
        tk.Label(
            root,
            text="AI Access Monitor is running in your browser.\nKeep this window open while using the dashboard.",
            pady=16,
            justify="center",
        ).pack()
        btn_row = tk.Frame(root)
        btn_row.pack(pady=4)
        tk.Button(btn_row, text="Open Dashboard", width=16, command=lambda: webbrowser.open(url)).pack(side="left", padx=6)
        tk.Button(btn_row, text="Quit", width=10, command=root.destroy).pack(side="left", padx=6)
        root.mainloop()
    except Exception:
        pass


def main():
    monitor = cc_trust.Monitor(Path.home())
    srv, url = cc_trust.start_server(monitor, port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        try:
            import webview

            webview.create_window(
                "AI Access Monitor",
                url,
                width=1320,
                height=880,
                min_size=(860, 580),
            )
            webview.start(gui="edgechromium")
        except Exception:
            _run_fallback(url)
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
