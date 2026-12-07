"""取证：按模拟源地址锁定滚动记录，并跟踪点击后从 A/B 两路到达的包。

设计要点：
- 滚动记录由转发器常驻维护（所有源共用，最多 128 条），取证无需提前选源。
- 点击取证时，从滚动记录中取该源最近 N 条作为“前段”，同时把该出口已有的
  UDP 实收记录一并带入；留存不足时按实际条数显示。
- 点击后，从 A、B 两路合计跟踪该源最先到达的 M 包作为“后段”。
- 每包用转发器收包时分配的单调 uid 标识（不是 src+seq），因此同源的两次试发
  即使包号相同，也会作为两条独立记录各自匹配 UDP 实收。
- 等待期内到达的前/后段包的实收结果都会补记；到期即冻结报告，迟到包不再改写。
"""
import ipaddress
import threading
import time

MAX_SPAN = 32          # 前/后段各最多取几包
MIN_WAIT = 0.1
MAX_WAIT = 600.0


class ForensicError(ValueError):
    """取证参数非法。"""


class ForensicBusy(ForensicError):
    """已有取证进行中（一次只开一份）。"""


class ForensicManager:
    def __init__(self, switch):
        self.switch = switch
        self.lock = switch.lock       # 与转发器共用锁，保证收包与取证边界一致
        self._active = None
        self._report = None
        self._next_id = 1
        self._timers = {}

    # ---------------- 开始 ----------------
    def start(self, src, egress, before=8, after=8, wait=5.0):
        try:
            src = str(ipaddress.IPv4Address(str(src).strip()))
        except Exception:
            raise ForensicError(f"非法模拟 IPv4 源地址：{src!r}")
        before = self._parse_count("前段包数", before)
        after = self._parse_count("后段包数", after)
        try:
            wait = float(wait)
        except (TypeError, ValueError):
            raise ForensicError("等待秒数必须是数字")
        if not MIN_WAIT <= wait <= MAX_WAIT:
            raise ForensicError(f"等待秒数需在 {MIN_WAIT:g}~{MAX_WAIT:g} 秒")
        if egress not in self.switch.ports:
            raise ForensicError(f"未知出口 {egress!r}")

        with self.lock:
            if egress not in self.switch.ports:      # 防并发拓扑变化
                raise ForensicError(f"未知出口 {egress!r}")
            if self._active is not None:
                raise ForensicBusy("已有取证进行中（一次只开一份）")

            start_mono = time.monotonic()
            start_wall = time.time()
            deadline_mono = start_mono + wait
            start_arr = self.switch._arr            # 点击时刻的收包边界

            # 只取该源已留存的最近 before 条；不足则按实际条数
            hist = [r for r in self.switch.pkt_buf if r["src"] == src]
            if len(hist) > before:
                hist = hist[-before:]

            # 前段包可能已在点击前实收；从该出口的滚动实收明细带入
            rx_hist = {}
            for rx in self.switch.ports[egress]["rx"]:
                uid = rx.get("uid")
                if uid is not None:
                    rx_hist[uid] = rx
            rows = [self._make_row("before", r, egress, rx_hist.get(r["uid"]))
                    for r in hist]

            rid = self._next_id
            self._next_id += 1
            report = {
                "id": rid, "src": src, "egress": egress,
                "before_requested": before, "after_requested": after,
                "before_locked": len(rows), "after_tracked": 0,
                "wait": round(wait, 3),
                "started": round(start_wall, 3),
                "deadline": round(start_wall + wait, 3),
                "status": "running", "rows": rows,
                "_start_arr": start_arr,
                "_deadline_mono": deadline_mono,
            }
            self._active = report
            self._report = report
            timer = threading.Thread(target=self._timer, args=(report,),
                                     daemon=True, name=f"forensic-{rid}")
            self._timers[rid] = timer
            timer.start()

        self.switch._event(
            "forensic",
            f"取证#{rid} 开始：源 {src}，出口 {egress}，前 {before}/后 {after}，"
            f"等待 {wait:g}s，已锁定 {len(rows)} 包")
        return self.snapshot()

    @staticmethod
    def _parse_count(name, value):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise ForensicError(f"{name}必须是整数")
        if isinstance(value, float) and not value.is_integer():
            raise ForensicError(f"{name}必须是整数")
        if not 1 <= n <= MAX_SPAN:
            raise ForensicError(f"{name}需在 1~{MAX_SPAN}")
        return n

    # ---------------- 实时挂钩：收包 / 出口实收 ----------------
    @staticmethod
    def _make_row(segment, rec, egress, rxrec):
        return {
            "segment": segment,
            "uid": rec["uid"],
            "arr": rec["arr"],
            "seq": rec.get("seq"),
            "run": rec.get("run"),
            "ingress": rec.get("ingress"),
            "ts": rec.get("ts"),
            "selected": egress in rec.get("targets", []),
            "selected_ports": list(rec.get("targets", [])),
            "rx": rxrec is not None,
            "rx_ts": rxrec.get("ts") if rxrec else None,
            "rx_ingress": rxrec.get("ingress") if rxrec else None,
        }

    def on_packet(self, rec):
        """每个合法数据包进入滚动记录后调用（转发器持锁）。"""
        with self.lock:
            rep = self._active
            if rep is None or rep["status"] != "running":
                return
            if rec["arr"] <= rep["_start_arr"]:      # 点击前到达，不属于后段
                return
            if rec["src"] != rep["src"]:              # 只跟踪本次取证的源
                return
            if time.monotonic() > rep["_deadline_mono"]:
                return                                # 到期后的迟到包不跟踪
            if rep["after_tracked"] >= rep["after_requested"]:
                return                                # 后段已取满
            rep["rows"].append(self._make_row("after", rec, rep["egress"], None))
            rep["after_tracked"] += 1

    def on_port_rx(self, pname, rxrec):
        """出口接收器收到一份数据后调用（转发器持锁）。"""
        with self.lock:
            rep = self._active
            if rep is None or rep["status"] != "running":
                return
            if pname != rep["egress"]:               # 只看本次取证选中的出口
                return
            if time.monotonic() > rep["_deadline_mono"]:
                return                                # 到期后的实收不改写报告
            uid = rxrec.get("uid")
            if uid is None:
                return
            for row in rep["rows"]:
                if row["uid"] == uid:
                    if not row["rx"]:
                        row["rx"] = True
                        row["rx_ts"] = rxrec.get("ts")
                        row["rx_ingress"] = rxrec.get("ingress")
                    return

    # ---------------- 到期冻结 ----------------
    def _timer(self, rep):
        remaining = rep["_deadline_mono"] - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
        with self.lock:
            if self._active is rep and rep["status"] == "running":
                self._finalize(rep)

    def _finalize(self, rep):
        rep["status"] = "finished"
        rep["finished"] = round(time.time(), 3)
        rep["after_missing"] = max(0, rep["after_requested"] - rep["after_tracked"])
        rep["selected_no_rx"] = [
            self._row_brief(r) for r in rep["rows"] if r["selected"] and not r["rx"]]
        rep["selected_no_rx_count"] = len(rep["selected_no_rx"])
        if self._active is rep:
            self._active = None
        self._timers.pop(rep["id"], None)
        self.switch._event(
            "forensic",
            f"取证#{rep['id']} 到期：前段锁定 {rep['before_locked']} 包，"
            f"后段跟踪 {rep['after_tracked']}/{rep['after_requested']}，"
            f"还缺 {rep['after_missing']} 包，"
            f"已选中未实收 {rep['selected_no_rx_count']} 包")

    @staticmethod
    def _row_brief(r):
        return {
            "segment": r["segment"], "seq": r["seq"], "run": r["run"],
            "ingress": r["ingress"], "uid": r["uid"],
        }

    # ---------------- 查询 / 清理 ----------------
    def snapshot(self):
        with self.lock:
            if self._report is None:
                return None
            rep = self._report
            out = {k: v for k, v in rep.items() if not k.startswith("_")}
            out["rows"] = [dict(r) for r in rep["rows"]]
            out["after_missing"] = max(
                0, rep["after_requested"] - rep["after_tracked"])
            no_rx = [self._row_brief(r) for r in rep["rows"]
                     if r["selected"] and not r["rx"]]
            out["selected_no_rx"] = no_rx
            out["selected_no_rx_count"] = len(no_rx)
            out["active"] = self._active is rep
            if rep["status"] == "running":
                out["remaining"] = round(max(
                    0.0, rep["_deadline_mono"] - time.monotonic()), 2)
            else:
                out["remaining"] = 0.0
            return out

    def reset(self):
        with self.lock:
            self._active = None
            self._report = None
            self._timers.clear()
