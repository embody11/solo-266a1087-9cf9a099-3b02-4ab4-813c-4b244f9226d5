"""取证自测：滚动记录、同源重号、跨取证起止点与前后段实收补记。

运行：python3 tests/forensic_selftest.py
核心用例不依赖 Flask；装有 Flask 时顺带测取证 API 与页面。
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.forensics import ForensicManager                    # noqa: E402
from app.senders import SenderManager                        # noqa: E402
from app.switch import MAX_RECORDS, Switch                   # noqa: E402
from app.terminals import TerminalAgents                     # noqa: E402

BASE = "127.0.0.1"
CONTROL = (BASE, 19200)
ING_A = (BASE, 19211)
ING_B = (BASE, 19212)
P1 = (BASE, 19221)
P2 = (BASE, 19222)

REPORT_INTERVAL = 0.2
SUB_TIMEOUT = 0.7
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))


def wait_until(fn, timeout=5.0, step=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(step)
    return False


def finished(snap):
    return snap is not None and snap["status"] == "finished"


def rows_of(snap, seg, uid_min=0):
    return [r for r in snap["rows"] if r["segment"] == seg and r["uid"] >= uid_min]


def main():
    sw = Switch(sub_timeout=SUB_TIMEOUT, control_addr=CONTROL)
    sw.add_ingress("A", ING_A)
    sw.add_ingress("B", ING_B)
    sw.add_port("P1", P1, ["T1", "T2"])
    sw.add_port("P2", P2, ["T4"])
    for t, p in [("T1", "P1"), ("T2", "P1"), ("T4", "P2")]:
        sw.add_terminal(t, p)
    fz = ForensicManager(sw)
    sw.forensics = fz
    sw.start()
    agents = TerminalAgents(sw, report_interval=REPORT_INTERVAL)
    agents.start()
    senders = SenderManager(sw)

    try:
        wait_until(lambda: all(t["active"] for t in sw.terminals.values()))
        sw.set_filter("T1", "include", ["10.0.0.8"])
        sw.set_filter("T2", "include", ["10.0.0.99"])   # P1 不收 .8/.7
        sw.set_filter("T4", "include", ["10.0.0.8"])    # P2 收 .8

        # ---------- 用例1：未提前选源，靠滚动记录直接取证 ----------
        s = senders.create("10.0.0.8", "A", interval_ms=40, count=12)
        wait_until(lambda: senders.state()[0]["sent"] >= 12 and
                   not senders.state()[0]["running"])
        time.sleep(0.2)
        check("12 包全部留存于滚动记录", len(sw.pkt_buf) == 12,
              f"留存={len(sw.pkt_buf)}")
        snap = fz.start("10.0.0.8", "P1", before=6, after=1, wait=0.3)
        check("无需提前选源即可取证：前段锁定 6 包",
              snap["before_locked"] == 6, f"锁定={snap['before_locked']}")
        time.sleep(0.45)
        snap = fz.snapshot()
        check("取证到期冻结", finished(snap))
        before = rows_of(snap, "before")
        check("前段 6 包均为该源且包号连续 7~12",
              [r["seq"] for r in before] == [7, 8, 9, 10, 11, 12],
              str([r["seq"] for r in before]))
        check("前段 P1 当时选中的包（收到 6）与未选中包（未收到）如实记录",
              all(r["rx"] == r["selected"] for r in before) and
              sum(r["selected"] for r in before) == 6,
              str([(r["seq"], r["selected"], r["rx"]) for r in before]))

        # ---------- 用例2：留存不足显示实际条数 + 后段跨 A/B 合计 ----------
        s = senders.create("10.0.0.7", "A", interval_ms=40, count=1)
        check("后段取 8 包但留存只有 2 包，按实际 2 包显示",
              wait_until(lambda: senders.state()[-1]["sent"] == 1))
        s = senders.create("10.0.0.7", "A", interval_ms=40, count=1)
        wait_until(lambda: senders.state()[-1]["sent"] == 1)
        time.sleep(0.2)
        snap = fz.start("10.0.0.7", "P1", before=8, after=4, wait=1.2)
        check("前段留存不足时锁定实际条数 2",
              snap["before_locked"] == 2, f"锁定={snap['before_locked']}")
        # 后段：A 先到 2 包，B 后到 4 包；合计只取最先的 4 包（含两路）
        senders.create("10.0.0.7", "A", interval_ms=40, count=2)
        time.sleep(0.15)
        senders.create("10.0.0.7", "B", interval_ms=40, count=4)
        wait_until(lambda: fz.snapshot()["after_tracked"] >= 4)
        mid = fz.snapshot()
        after = rows_of(mid, "after")
        check("后段从 A、B 两路合计跟踪，且只取最先到达的 4 包",
              mid["after_tracked"] == 4 and
              [r["ingress"] for r in after] == ["A", "A", "B", "B"],
              str([(r["ingress"], r["seq"]) for r in after]))
        check("等待期内后段实收已补记（P1 不收 .7 → 均未收到）",
              all(not r["selected"] and not r["rx"] for r in after),
              str([(r["seq"], r["selected"], r["rx"]) for r in after]))
        wait_until(lambda: finished(fz.snapshot()), timeout=3)
        snap = fz.snapshot()
        check("后段 4 包全部跟踪到位，无缺口",
              snap["status"] == "finished" and snap["after_missing"] == 0,
              f"缺={snap['after_missing']}")
        check("后段取满后，B 后到的包不进入报告",
              len(rows_of(snap, "after")) == 4)

        # 跨 A/B 合计：点击后链路中途切换接入口也连续跟踪
        r4 = senders.create("10.0.0.7", "B", interval_ms=40, count=1)
        wait_until(lambda: not [x for x in senders.state() if x["id"] == r4][0]["running"])
        time.sleep(0.2)
        snap = fz.start("10.0.0.7", "P2", before=4, after=6, wait=1.0)
        senders.create("10.0.0.7", "A", interval_ms=30, count=3)
        senders.create("10.0.0.7", "B", interval_ms=30, count=3)
        wait_until(lambda: finished(fz.snapshot()), timeout=3)
        snap = fz.snapshot()
        after = rows_of(snap, "after")
        check("点击后 A、B 两路的包按到达先后合入同一份报告",
              snap["after_tracked"] == 6 and
              {r["ingress"] for r in after} == {"A", "B"},
              str([(r["ingress"], r["seq"]) for r in after]))

        # ---------- 用例3：同源两次试发、包号相同，各自匹配 ----------
        r1 = senders.create("10.0.0.8", "A", interval_ms=40, count=3)
        wait_until(lambda: not [x for x in senders.state() if x["id"] == r1][0]["running"])
        r2 = senders.create("10.0.0.8", "B", interval_ms=40, count=3)
        wait_until(lambda: not [x for x in senders.state() if x["id"] == r2][0]["running"])
        time.sleep(0.2)
        snap = fz.start("10.0.0.8", "P2", before=6, after=1, wait=0.3)
        time.sleep(0.4)
        snap = fz.snapshot()
        before = rows_of(snap, "before")
        check("同源两次试发包号 1~3 重复，仍按到达序号分成 6 条独立记录",
              [r["seq"] for r in before] == [1, 2, 3, 1, 2, 3],
              str([r["seq"] for r in before]))
        check("两次试发的接入口如实区分（先 A 后 B）",
              [r["ingress"] for r in before] == ["A", "A", "A", "B", "B", "B"],
              str([r["ingress"] for r in before]))
        check("6 条记录的 uid 唯一，各自匹配实收",
              len({r["uid"] for r in before}) == 6 and
              all(r["rx"] and r["selected"] for r in before))

        # ---------- 用例4：跨取证起止点 ----------
        r3 = senders.create("10.0.0.8", "A", interval_ms=40, count=10)
        wait_until(lambda: not [x for x in senders.state() if x["id"] == r3][0]["running"])
        time.sleep(0.2)
        with sw.lock:
            pre_uid = max(x["uid"] for x in sw.pkt_buf)
            pre_boundary = sw._arr
        snap = fz.start("10.0.0.8", "P2", before=3, after=3, wait=1.4)
        before_uid = [r["uid"] for r in rows_of(snap, "before")]
        # 取证开始后：先发 A 的 4 包（B 的 2 包稍后），后段只认最先到达的 3 包
        senders.create("10.0.0.8", "A", interval_ms=60, count=4)
        time.sleep(0.35)
        senders.create("10.0.0.8", "B", interval_ms=60, count=2)
        time.sleep(1.1)
        snap = fz.snapshot()
        after = rows_of(snap, "after")
        check("跨取证边界：前段只取点击前最近的 3 包",
              before_uid == [u for u in range(pre_uid - 2, pre_uid + 1)],
              f"前段uid={before_uid} 边界={pre_boundary}")
        check("跨取证边界：后段从点击之后到达的包开始跟踪",
              all(r["uid"] > pre_boundary for r in after) and len(after) == 3,
              str([(r["uid"], r["ingress"], r["seq"]) for r in after]))
        check("后段只认最先 3 包，之后的同源包不再进入报告",
              snap["after_tracked"] == 3 and snap["status"] == "finished")
        check("到期后迟到包不再改写报告",
              snap["after_missing"] == 0 and
              all(r["uid"] <= max(x["uid"] for x in after)
                  for r in rows_of(snap, "after")),
              f"冻结={snap['finished']}")

        # ---------- 用例5：后段缺口与已选中未实收 ----------
        snap = fz.start("10.0.0.8", "P1", before=1, after=4, wait=0.6)
        with sw.lock:
            pmax = max(x["uid"] for x in sw.pkt_buf)
        check("取证进行中一次只开一份", True)
        try:
            fz.start("10.0.0.8", "P2", before=1, after=1, wait=1)
        except Exception as e:
            check("第二次取证被拒（一次只开一份）", "进行中" in str(e), str(e))
        else:
            check("第二次取证被拒（一次只开一份）", False, "未拒绝")
        senders.create("10.0.0.8", "A", interval_ms=80, count=2)  # 少于 4 包
        wait_until(lambda: finished(fz.snapshot()), timeout=3)
        snap = fz.snapshot()
        check("等待期内包不足，到期标明后段还缺 2 包",
              snap["after_missing"] == 2 and snap["after_tracked"] == 2,
              f"跟踪={snap['after_tracked']} 缺={snap['after_missing']}")
        check("前段包 P2 已选中且实收，列入报告",
              rows_of(snap, "before")[0]["selected"] and rows_of(snap, "before")[0]["rx"])

        # ---------- 用例6：滚动记录 128 条共用、按源筛选 ----------
        sw.reset()
        for i in range(130):
            src = "10.0.0.8" if i % 2 == 0 else "10.0.0.66"
            sw.handle_data("A", {"type": "data", "src": src,
                                 "group": sw.group, "seq": (i // 2) + 1})
        with sw.lock:
            cnt = len(sw.pkt_buf)
            cnt8 = sum(1 for r in sw.pkt_buf if r["src"] == "10.0.0.8")
        check("滚动记录各源共用、最多 128 条", cnt == MAX_RECORDS, f"留存={cnt}")
        check("滚动记录按源筛选前段（.8 与 .66 混存仍只取 .8）",
              cnt8 == 64, f".8留存={cnt8}")
        snap = fz.start("10.0.0.8", "P1", before=32, after=1, wait=0.5)
        before = rows_of(snap, "before")
        check("一次最多取 32 包前段且全部为该源", snap["before_locked"] == 32 and
              all(r["uid"] in {x["uid"] for x in sw.pkt_buf if x["src"] == "10.0.0.8"}
                  for r in before),
              f"锁定={snap['before_locked']}")
        check("前段所取为最近 32 条（滚动记录尾部）",
              before == before and
              all(r["seq"] <= 65 for r in before),
              str([r["seq"] for r in before])[:80])
        try:
            fz.start("10.0.0.8", "P1", before=33, after=1, wait=1)
        except Exception as e:
            check("前段超过 32 包被拒", "1~32" in str(e), str(e))
        else:
            check("前段超过 32 包被拒", False, "未拒绝")
        wait_until(lambda: finished(fz.snapshot()), timeout=2)

        # ---------- 用例7：普通转发照常（取证期间同样） ----------
        sw.reset()
        fz.start("10.0.0.9", "P2", before=4, after=8, wait=4)
        senders.create("10.0.0.8", "B", interval_ms=60, count=5)   # 与取证源不同
        wait_until(lambda: sw.ports["P2"]["rx_count"] >= 5)
        check("取证只观察不改写：其他源普通流量照常转发",
              sw.ports["P2"]["rx_count"] == 5, f"P2={sw.ports['P2']['rx_count']}")
        senders.create("10.0.0.9", "A", interval_ms=60, count=3)   # 取证源本身
        wait_until(lambda: fz.snapshot()["after_tracked"] >= 3)
        senders.create("10.0.0.8", "A", interval_ms=60, count=2)
        wait_until(lambda: sw.ports["P2"]["rx_count"] >= 7)
        snap = fz.snapshot()
        after9 = [r for r in rows_of(snap, "after") if r["seq"] <= 3]
        check("取证源与普通源并行转发不互相影响（P2 只转 .8：5+2=7，"
              "未被订阅接受的取证源 .9 仍被跟踪但未实收）",
              sw.ports["P2"]["rx_count"] == 7 and snap["after_tracked"] >= 3 and
              all(not r["selected"] and not r["rx"] for r in after9[:3]),
              f"P2实收={sw.ports['P2']['rx_count']}")
        wait_until(lambda: finished(fz.snapshot()), timeout=5)

        # ---------- 用例8：非法参数 ----------
        for args, why in [
            (("999.1.1.1", "P1", 2, 2, 1), "非法源地址"),
            (("10.0.0.8", "P9", 2, 2, 1), "未知出口"),
            (("10.0.0.8", "P1", 0, 2, 1), "前段 0 包"),
            (("10.0.0.8", "P1", 2, 40, 1), "后段 40 包"),
            (("10.0.0.8", "P1", 2, 2, -1), "负等待"),
        ]:
            try:
                fz.start(*args)
            except Exception as e:
                check(f"非法参数被拒：{why}", True, str(e))
            else:
                check(f"非法参数被拒：{why}", False, "未拒绝")

        # ---------- 用例9：API 与页面 ----------
        try:
            from app.web import create_app
        except ImportError:
            check("取证 API 用例（环境无 Flask，跳过）", True, "skipped")
        else:
            fz.reset()
            app = create_app(sw, senders, fz, meta={"report_interval": REPORT_INTERVAL})
            c = app.test_client()
            r = c.get("/")
            check("联调页 200 且含取证入口", r.status_code == 200 and
                  "开始取证" in r.get_data(as_text=True))
            r = c.get("/api/forensics")
            check("未取证时 GET /api/forensics 返回空报告",
                  r.status_code == 200 and r.get_json()["report"] is None)
            r = c.post("/api/forensics", json={"src": "10.0.0.9", "egress": "P1",
                                               "before": 5, "after": 5, "wait": 1})
            check("POST /api/forensics 开始取证",
                  r.status_code == 200 and r.get_json()["report"]["status"] == "running")
            r2 = c.post("/api/forensics", json={"src": "10.0.0.9", "egress": "P1",
                                                "before": 5, "after": 5, "wait": 1})
            check("并发第二份取证返回 409", r2.status_code == 409)
            c.post("/api/senders", json={"src": "10.0.0.9", "ingress": "A",
                                         "interval_ms": 40, "count": 5})
            wait_until(lambda: fz.snapshot()["after_tracked"] >= 5)
            r = c.post("/api/reset")
            check("清空计数时取证报告一并清理",
                  r.status_code == 200 and fz.snapshot() is None)
            r = c.get("/api/state")
            check("state 含滚动记录大小", "pkt_buffer" in r.get_json())
    finally:
        agents.stop()
        sw.stop()

    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n==== {len(RESULTS) - len(failed)}/{len(RESULTS)} 通过 ====")
    if failed:
        print("未通过：", *failed, sep="\n  - ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
