"""Flask 联调页：终端名单、续报开关、源试发、出口实收、取证。"""
import re

from flask import Flask, jsonify, render_template, request


def create_app(switch, senders, forensics=None, meta=None):
    app = Flask(__name__)
    meta = meta or {}

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/state")
    def api_state():
        st = switch.state()
        st["senders"] = senders.state()
        st["meta"] = meta
        return jsonify(st)

    @app.post("/api/terminal/<name>/filter")
    def api_filter(name):
        body = request.get_json(force=True, silent=True) or {}
        mode = body.get("mode", "")
        sources = body.get("sources", [])
        if isinstance(sources, str):  # 允许直接贴文本
            sources = [s for s in re.split(r"[\s,;]+", sources) if s]
        ok, msg = switch.set_filter(name, mode, sources)
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

    @app.post("/api/terminal/<name>/reporting")
    def api_reporting(name):
        body = request.get_json(force=True, silent=True) or {}
        ok, msg = switch.set_reporting(name, bool(body.get("enabled")))
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 404)

    @app.post("/api/senders")
    def api_sender_new():
        body = request.get_json(force=True, silent=True) or {}
        try:
            sid = senders.create(body.get("src", ""), body.get("ingress", ""),
                                 body.get("interval_ms", 500),
                                 body.get("count", 0))
        except Exception as e:
            return jsonify({"ok": False, "message": str(e)}), 400
        return jsonify({"ok": True, "id": sid})

    @app.post("/api/senders/<int:sid>/stop")
    def api_sender_stop(sid):
        ok = senders.stop(sid)
        return jsonify({"ok": ok}), (200 if ok else 404)

    @app.post("/api/reset")
    def api_reset():
        switch.reset()
        return jsonify({"ok": True})

    @app.post("/api/forensics")
    def api_forensic_start():
        if forensics is None:
            return jsonify({"ok": False, "message": "取证未装配"}), 503
        body = request.get_json(force=True, silent=True) or {}
        try:
            snap = forensics.start(body.get("src", ""), body.get("egress", ""),
                                   body.get("before", 8), body.get("after", 8),
                                   body.get("wait", 5))
        except Exception as e:
            code = 409 if type(e).__name__ == "ForensicBusy" else 400
            return jsonify({"ok": False, "message": str(e)}), code
        return jsonify({"ok": True, "report": snap})

    @app.get("/api/forensics")
    def api_forensic_get():
        if forensics is None:
            return jsonify({"ok": False, "report": None}), 404
        return jsonify({"ok": True, "report": forensics.snapshot()})

    return app
