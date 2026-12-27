#!/usr/bin/env python3
"""雲端共用歷史小包產生器（資產 v122 試點，GitHub Actions 自動排程版）。

只放公開非敏感行情：法人表最新一日、加權/櫃買指數日K、月營收彙總最新月。
輸出 manifest.json + 三個 pack，供 app 以 manifest 比對
（sha256/bytes/fnv1a/dataDate）後才下載，CDN 優先退 raw。
不含個人設定、自選、Key 或私人資料。

排程安全原則（休市/來源失敗不毒化上一版）：
- 逐包獨立：單包抓取失敗或完整性異常時保留舊包與舊 manifest 條目，
  其餘包照常更新；無舊包可保留才整體失敗。
- dataDate 不倒退：新包資料日期比舊包舊就保留舊包。
- 只推變化：pack 內容（sha256）沒變就不重寫檔案、不動 updatedAt；
  三包都沒變（例如休市）manifest 也不動，workflow 自然無 commit。
  manifest 與現有 pack 不一致時（上次 packs 已推、manifest 沒推上）
  會自動重建 manifest 補上。
- 推送順序由 workflow 負責：先 packs、後 manifest，避免 manifest
  指向未上線的 pack。

用法：
  python3 gen_cloud_hist.py [--out DIR]
  預設輸出到 repo 內的 history/（腳本在 tools/ 或 history/ 皆可），
  本機 workspace 版預設輸出到 ../github-release/history/。
  也可用環境變數 CLOUD_HIST_OUT 指定。
"""
import argparse, csv, hashlib, io, json, os, re, sys, time, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

TPE = timezone(timedelta(hours=8))
UA = {"User-Agent": "Mozilla/5.0 (da-ren-chou-ma cloud-history)",
      "Accept-Language": "zh-TW,zh;q=0.9"}

def default_out():
    env = os.environ.get("CLOUD_HIST_OUT")
    if env:
        return Path(env)
    here = Path(__file__).resolve().parent
    # workspace 版：apk/history/ -> apk/github-release/history/
    cand = here.parent / "github-release" / "history"
    if (here.parent / "github-release").is_dir():
        return cand
    # repo 版：tools/ 或 history/ -> repo 根/history/
    if here.name == "history":
        return here
    return here.parent / "history"

def fetch(url, referer=None, encoding="utf-8", tries=3):
    last = None
    for i in range(tries):
        try:
            h = dict(UA)
            if referer: h["Referer"] = referer
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
            return raw.decode(encoding, errors="replace")
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 + i * 3)
    raise RuntimeError(f"fetch failed {url}: {last}")

def num(s):
    try: return int(str(s).replace(",", "").strip())
    except Exception: return 0

def fnum(s):
    try: return float(str(s).replace(",", "").strip())
    except Exception: return None

def roc_to_iso(s):
    p = str(s).strip().split("/")
    if len(p) != 3: return ""
    y = int(p[0]);  y = y + 1911 if y < 1000 else y
    return f"{y:04d}-{int(p[1]):02d}-{int(p[2]):02d}"

def fnv1a(text):
    h = 0x811c9dc5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"

# ---------- 法人表最新一日（T86 + 櫃買 + 注意/處置名單） ----------
def gen_inst():
    today = datetime.now(TPE).date()
    for back in range(0, 8):
        d = today - timedelta(days=back)
        ds = d.strftime("%Y%m%d")
        try:
            j = json.loads(fetch(
                f"https://www.twse.com.tw/rwd/zh/fund/T86?date={ds}&selectType=ALLBUT0999&response=json"))
        except Exception:
            continue
        if j.get("stat") != "OK" or not j.get("data"):
            continue
        date_str = ds
        t86 = j["data"]
        break
    else:
        raise RuntimeError("T86 近8日無資料")
    slash = f"{date_str[:4]}/{date_str[4:6]}/{date_str[6:]}"
    tj = json.loads(fetch(
        "https://www.tpex.org.tw/www/zh-tw/insti/dailyTrade?date="
        + slash.replace("/", "%2F") + "&type=Daily&sect=AL&id=&response=json"))
    tpex = tj["tables"][0]["data"]
    if not tpex:
        raise RuntimeError("櫃買法人資料空")
    excluded = set()
    for kind in ("punish", "notice"):
        try:
            ej = json.loads(fetch(f"https://www.twse.com.tw/rwd/zh/announcement/{kind}?response=json"))
            for row in ej.get("data") or []:
                if len(row) > 2 and row[2]: excluded.add(str(row[2]).strip())
                if len(row) > 1 and row[1]: excluded.add(str(row[1]).strip())
        except Exception:
            pass
    is_ord = lambda c: bool(re.fullmatch(r"\d{4}", c)) and not c.startswith("00")
    is_etf = lambda c: bool(re.fullmatch(r"00\d{2,4}[A-Z]?", c))
    rows = []
    for r in t86:
        code = str(r[0]).strip()
        if not (is_ord(code) or is_etf(code)): continue
        rows.append({"code": code, "name": str(r[1]).strip(), "market": "上市",
                     "etf": not is_ord(code), "foreign": num(r[4]) + num(r[7]),
                     "trust": num(r[10]), "dealer": num(r[11]), "total": num(r[18])})
    n_listed = len(rows)
    for r in tpex:
        code = str(r[0]).strip()
        if not (is_ord(code) or is_etf(code)): continue
        rows.append({"code": code, "name": str(r[1]).strip(), "market": "上櫃",
                     "etf": not is_ord(code), "foreign": num(r[4]),
                     "trust": num(r[13]), "dealer": num(r[22]), "total": num(r[23])})
    if len(rows) < 500 or n_listed < 300 or len(rows) - n_listed < 200:
        raise RuntimeError(
            f"法人 rows 異常少: total={len(rows)} 上市={n_listed} 上櫃={len(rows)-n_listed}")
    # 來源回傳順序每次可能不同，定序避免內容沒變卻天天假更新 commit
    rows.sort(key=lambda r: (r["market"], r["code"]))
    return {"date": date_str, "rows": rows, "excluded": sorted(excluded)}, date_str, len(rows)

# ---------- 指數日K（加權 Yahoo OHLC + FMTQIK 量；櫃買官方 OHLC + 日成交量值） ----------
def month_starts(n):
    now = datetime.now(TPE)
    y, m = now.year, now.month
    for _ in range(n):
        yield y, m
        m -= 1
        if m == 0: y, m = y - 1, 12

def gen_index_k():
    # 加權 OHLC: Yahoo ^TWII
    yj = json.loads(fetch(
        "https://query1.finance.yahoo.com/v8/finance/chart/%5ETWII?range=2y&interval=1d"))
    res = yj["chart"]["result"][0]
    ts, q = res["timestamp"], res["indicators"]["quote"][0]
    taiex = []
    for i, t in enumerate(ts):
        if q["close"][i] is None: continue
        d = datetime.fromtimestamp(t, TPE).strftime("%Y-%m-%d")
        taiex.append({"date": d, "o": round(q["open"][i], 2), "h": round(q["high"][i], 2),
                      "l": round(q["low"][i], 2), "c": round(q["close"][i], 2), "v": None})
    # 加權量: FMTQIK 成交股數/1000（張）
    vols = {}
    for y, m in month_starts(14):
        try:
            fj = json.loads(fetch(
                f"https://www.twse.com.tw/rwd/zh/afterTrading/FMTQIK?response=json&date={y}{m:02d}01"))
            for r in fj.get("data") or []:
                d, sh = roc_to_iso(r[0]), fnum(r[1])
                if d and sh: vols[d] = round(sh / 1000)
        except Exception:
            pass
        time.sleep(0.4)
    for r in taiex:
        if r["date"] in vols: r["v"] = vols[r["date"]]
    taiex = taiex[-280:]
    # 櫃買 OHLC + 量
    otc_map, ovols = {}, {}
    for y, m in month_starts(14):
        try:
            ij = json.loads(fetch(
                f"https://www.tpex.org.tw/www/zh-tw/indexInfo/inx?date={y}/{m:02d}/01&id=&response=json"))
            for r in ij["tables"][0]["data"]:
                d = roc_to_iso(r[0])
                if d and fnum(r[4]) is not None:
                    otc_map[d] = {"date": d, "o": fnum(r[1]), "h": fnum(r[2]),
                                  "l": fnum(r[3]), "c": fnum(r[4]), "v": None}
        except Exception:
            pass
        try:
            vj = json.loads(fetch(
                f"https://www.tpex.org.tw/www/zh-tw/afterTrading/tradingIndex?date={y}/{m:02d}/01&response=json"))
            for r in vj["tables"][0]["data"]:
                d, lots = roc_to_iso(r[0]), fnum(r[1])
                if d and lots: ovols[d] = round(lots)
        except Exception:
            pass
        time.sleep(0.4)
    otc = [otc_map[d] for d in sorted(otc_map)][-280:]
    for r in otc:
        if r["date"] in ovols: r["v"] = ovols[r["date"]]
    if len(taiex) < 200 or len(otc) < 200:
        raise RuntimeError(f"指數K bars 不足 taiex={len(taiex)} otc={len(otc)}")
    data_date = max(taiex[-1]["date"], otc[-1]["date"]).replace("-", "")
    return {"taiex": taiex, "otc": otc}, data_date, len(taiex) + len(otc)

# ---------- 月營收彙總最新月（MOPS t21sc03 上市+上櫃） ----------
def gen_revenue():
    now = datetime.now(TPE)
    y, m = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    for _ in range(3):
        rows = {}
        for seg in ("sii", "otc"):
            html = fetch(f"https://mopsov.twse.com.tw/nas/t21/{seg}/t21sc03_{y-1911}_{m}_0.html",
                         referer="https://mopsov.twse.com.tw/", encoding="big5")
            for tr in re.findall(r"<tr[^>]*>.*?</tr>", html, re.S | re.I):
                cells = [re.sub(r"<[^>]+>", "", c).strip()
                         for c in re.findall(r"<t[dh][^>]*>.*?</t[dh]>", tr, re.S | re.I)]
                if len(cells) < 10 or not re.fullmatch(r"\d{4,6}[A-Z]?", cells[0]):
                    continue
                rev = fnum(cells[2])
                if rev is None: continue
                # [本月營收(仟元), 年增%, 累計年增%]
                rows[cells[0]] = [rev, fnum(cells[6]), fnum(cells[9])]
            time.sleep(0.4)
        if len(rows) >= 500:
            ym = f"{y}{m:02d}"
            rows = {k: rows[k] for k in sorted(rows)}
            return {"ym": ym, "rows": rows}, ym, len(rows)
        m -= 1
        if m == 0: y, m = y - 1, 12
    raise RuntimeError("月營收彙總無資料")

# ---------- 分時備份（加權/櫃買/台指日夜盤，保留最近 14 個時段） ----------
# 來源皆免 Key（Actions 不能放使用者富果 Key）：
# 加權 Yahoo ^TWII 1分（5日可回補）；櫃買 StockLens 公開 API
# index-minutes（每分鐘收盤，櫃買官方 OHLC 驗證後才收；Yahoo 無櫃買
# 代號、MIS/櫃買官網無分時序列）；台指日/夜鉅亨 charting（只回最新
# 時段，靠排程時點收集：14:10 收日盤、05:10 收夜盤，時段未結束或
# 時段不符一律不收、保留舊包，絕不把盤中部分分時存成完整）。
INTRADAY_KEEP = 14
INTRADAY_AXES = {"taiex": (540, 270), "otc": (540, 270),
                 "txf_day": (525, 300), "txf_night": (900, 840)}

def _session(date, ref, source, points):
    points = sorted(points, key=lambda p: p[0])
    return {"date": date, "ref": ref, "source": source,
            "complete": True, "points": points}

def merge_intraday(series, old_data, new_sessions):
    """新舊時段合併：同日取較完整者（點數/最後分鐘），保留最近 14 時段。"""
    by_date = {}
    for s in (old_data or {}).get("sessions", []):
        if s.get("date") and s.get("points"):
            by_date[s["date"]] = s
    for s in new_sessions:
        old = by_date.get(s["date"])
        if old:
            score = lambda x: (len(x["points"]), x["points"][-1][0])
            if score(old) > score(s):
                if s.get("ref") is not None and old.get("ref") is None:
                    old = dict(old, ref=s["ref"])
                by_date[s["date"]] = old
                continue
            if s.get("ref") is None and old.get("ref") is not None:
                s = dict(s, ref=old["ref"])
        by_date[s["date"]] = s
    sessions = [by_date[d] for d in sorted(by_date)][-INTRADAY_KEEP:]
    if not sessions:
        raise RuntimeError(f"{series} 無分時時段")
    start, span = INTRADAY_AXES[series]
    data = {"series": series, "axis": {"startClock": start, "span": span},
            "keepSessions": INTRADAY_KEEP, "sessions": sessions}
    rows = sum(len(s["points"]) for s in sessions)
    return data, sessions[-1]["date"].replace("-", ""), rows

def _cum_vwap(points):
    out, cum = [], 0.0
    for i, p in enumerate(points):
        cum += p[1]
        out.append(p + [round(cum / (i + 1), 2)])
    return out

def _stocklens():
    return json.loads(fetch("https://luvai.me/api/index-minutes"))

def _stocklens_session(v, source):
    # points [[hhmm, close]...] 09:01–13:33；min 以 09:00 起算、夾到 270
    by_min = {}
    for hhmm, close in v.get("points") or []:
        clock = int(str(hhmm)[:2]) * 60 + int(str(hhmm)[2:])
        mn = min(max(clock - 540, 0), 270)
        by_min[mn] = [mn, round(float(close), 2), round(float(close), 2),
                      round(float(close), 2), 0]
    points = _cum_vwap([by_min[k] for k in sorted(by_min)])
    if len(points) < 200 or points[-1][0] < 265:
        raise RuntimeError(f"StockLens 分時不完整 points={len(points)}")
    return _session(v["date"], v.get("prev"), source, points)

def gen_intraday_taiex(old_data=None):
    try:
        yj = json.loads(fetch(
            "https://query1.finance.yahoo.com/v8/finance/chart/%5ETWII?range=5d&interval=1m"))
        res = yj["chart"]["result"][0]
        ts, q = res["timestamp"], res["indicators"]["quote"][0]
        days = {}
        for i, t in enumerate(ts):
            if q["close"][i] is None: continue
            dt = datetime.fromtimestamp(t, TPE)
            clock = dt.hour * 60 + dt.minute
            mn = clock - 540
            if mn < 0 or mn > 270: continue
            days.setdefault(dt.strftime("%Y-%m-%d"), {})[mn] = [
                mn, round(q["close"][i], 2),
                round(q["high"][i] if q["high"][i] is not None else q["close"][i], 2),
                round(q["low"][i] if q["low"][i] is not None else q["close"][i], 2), 0]
        sessions, prev_close = [], None
        for date in sorted(days):
            pts = _cum_vwap([days[date][k] for k in sorted(days[date])])
            if len(pts) >= 200 and pts[-1][0] >= 265:  # 只收完整時段
                sessions.append(_session(date, prev_close, "Yahoo ^TWII 1分", pts))
            if pts:
                prev_close = pts[-1][1]
        if not sessions:
            raise RuntimeError("Yahoo 加權分時無完整時段")
        return merge_intraday("taiex", old_data, sessions)
    except Exception:
        v = _stocklens().get("tse")
        if not v:
            raise
        return merge_intraday("taiex", old_data,
                              [_stocklens_session(v, "StockLens index-minutes")])

def gen_intraday_otc(old_data=None):
    v = _stocklens().get("otc")
    if not v:
        raise RuntimeError("StockLens 無櫃買分時")
    sess = _stocklens_session(v, "StockLens index-minutes（櫃買官方OHLC驗證）")
    # 以櫃買官方日資料驗證收盤/高/低，不符不收（第三方來源防毒化）
    rows = json.loads(fetch("https://www.tpex.org.tw/openapi/v1/tpex_index"))
    official = {r["Date"]: r for r in rows}
    o = official.get(sess["date"].replace("-", ""))
    if o:
        for key, val in (("Close", v.get("last")), ("High", v.get("high")),
                         ("Low", v.get("low"))):
            if val is None or abs(float(o[key]) - float(val)) > 0.02:
                raise RuntimeError(
                    f"櫃買分時與官方 {key} 不符 {val} vs {o[key]}")
    return merge_intraday("otc", old_data, [sess])

def _cnyes_txf():
    now = int(time.time())
    j = json.loads(fetch(
        "https://ws.api.cnyes.com/ws/api/v1/charting/history"
        f"?symbol=TWF:TXF:FUTURE&resolution=1&from={now - 3 * 86400}&to={now + 3600}"))
    d = j.get("data") or {}
    if not d.get("t"):
        raise RuntimeError("鉅亨台指分時空")
    ref = None
    try:
        qj = json.loads(fetch(
            "https://ws.api.cnyes.com/ws/api/v1/quote/quotes/TWF:TXF:FUTURES"))
        ref = ((qj.get("data") or [{}])[0]).get("21")
    except Exception:
        pass
    return d, ref

def gen_intraday_txf(night):
    def gen(old_data=None):
        series = "txf_night" if night else "txf_day"
        start, span = INTRADAY_AXES[series]
        d, quote_ref = _cnyes_txf()
        rows = []
        for i, t in enumerate(d["t"]):
            dt = datetime.fromtimestamp(t, TPE)
            clock = dt.hour * 60 + dt.minute
            is_night_bar = clock >= 900 or clock <= 300
            if is_night_bar != night:
                continue
            sess_date = dt.date() - timedelta(days=1) if (night and clock <= 300) \
                else dt.date()
            mn = ((clock - start) % 1440 + 1440) % 1440
            if mn > span or d["c"][i] is None:
                continue
            rows.append((sess_date.isoformat(), [mn, d["c"][i], d["h"][i],
                        d["l"][i], round(d["v"][i] or 0),
                        round(d["vwap"][i], 2) if d.get("vwap") and d["vwap"][i] is not None
                        else d["c"][i]]))
        if not rows:
            raise RuntimeError(f"鉅亨目前非{'夜' if night else '日'}盤時段，無該時段分時")
        sess_date = max(r[0] for r in rows)
        by_min = {p[0]: p for dt_, p in rows if dt_ == sess_date}
        points = [by_min[k] for k in sorted(by_min)]
        # 時段必須已結束且完整才收（盤中部分分時不存成完整備份）
        now = datetime.now(TPE)
        end = datetime.fromisoformat(sess_date).replace(tzinfo=TPE)
        end += timedelta(days=1, hours=5, minutes=5) if night \
            else timedelta(hours=13, minutes=50)
        if now < end:
            raise RuntimeError(f"{'夜' if night else '日'}盤時段未結束，不收部分分時")
        if len(points) < (600 if night else 200) or points[-1][0] < span - 10:
            raise RuntimeError(
                f"台指{'夜' if night else '日'}盤分時不完整 points={len(points)}")
        # 參考價只在下一時段開始前可信（日盤 15:00 夜盤開始前；
        # 夜盤次一平日 08:45 日盤開始前，含週末/假日），之外 quote
        # 已切下一時段；窗外留 null，合併時保留舊 ref
        if night:
            nxt = end.date()
            while nxt.weekday() >= 5:
                nxt += timedelta(days=1)
            in_window = now < datetime(nxt.year, nxt.month, nxt.day,
                                       8, 45, tzinfo=TPE)
        else:
            in_window = now < end.replace(hour=15, minute=0)
        ref = quote_ref if in_window else None
        return merge_intraday(series, old_data,
                              [_session(sess_date, ref, "鉅亨台指期分時", points)])
    return gen

# ---------- 夜盤期權籌碼（三大法人 Ah + TX/CDF 官方收盤） ----------
def _taifex_csv(path, params):
    body = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(
        "https://www.taifex.com.tw/cht/3/" + path, data=body, headers={
            **UA, "Referer": "https://www.taifex.com.tw/cht/3/" + path.replace("Down", ""),
            "Origin": "https://www.taifex.com.tw",
            "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    text = raw.decode("big5", errors="replace")
    if text.lstrip().startswith("<"):
        return []
    return [dict(r) for r in csv.DictReader(io.StringIO(text))]

def gen_chips_night(old_data=None):
    """單次排程抓夜盤三大法人，手機只讀 CDN 小包、不直打期交所。
    歸屬日=次一交易日（假日後在未來）；依序試精確歸屬日、
    歸屬-14..歸屬範圍、開盤日形狀。來源被擋(403)就拋錯保留舊包。"""
    today = datetime.now(TPE).date()
    # 候選歸屬日：今天起往後找平日（假日由資料本身決定，取最新列日期）
    end = today + timedelta(days=4)
    start = today - timedelta(days=14)
    rows = _taifex_csv("futContractsDateAhDown", {
        "queryStartDate": start.strftime("%Y/%m/%d"),
        "queryEndDate": end.strftime("%Y/%m/%d"), "commodityId": "TXF"})
    dates = sorted({(r.get("日期") or "").strip() for r in rows if r.get("日期")})
    if not dates:
        # 2026-12-27 實測 www 被 Cloudflare 403（海外 IP）、OpenAPI 無
        # 夜盤三大法人、FinMind 夜盤法人需付費層：無替代來源，拋錯保留
        # 舊包（不產價格-only 假包毒化 app 驗證），手機直連/快取為備援。
        raise RuntimeError("夜盤三大法人無資料（www Cloudflare 限流、"
                           "OpenAPI 無夜盤法人）保留舊包")
    date = dates[-1]
    def only(rs):
        return [r for r in rs if (r.get("日期") or "").strip() == date]
    txf = only(rows)
    time.sleep(2)
    mxf = only(_taifex_csv("futContractsDateAhDown", {
        "queryStartDate": start.strftime("%Y/%m/%d"),
        "queryEndDate": end.strftime("%Y/%m/%d"), "commodityId": "MXF"}))
    time.sleep(2)
    tmf = only(_taifex_csv("futContractsDateAhDown", {
        "queryStartDate": start.strftime("%Y/%m/%d"),
        "queryEndDate": end.strftime("%Y/%m/%d"), "commodityId": "TMF"}))
    time.sleep(2)
    opt = only(_taifex_csv("callsAndPutsDateAhDown", {
        "queryStartDate": start.strftime("%Y/%m/%d"),
        "queryEndDate": end.strftime("%Y/%m/%d"), "commodityId": "TXO"}))
    if len(txf) < 3 or len(mxf) < 3 or len(tmf) < 3 or len(opt) < 3:
        raise RuntimeError(f"夜盤籌碼不完整 {date} txf={len(txf)} mxf={len(mxf)} tmf={len(tmf)} opt={len(opt)}")
    def price(commodity):
        try:
            time.sleep(2)
            rs = _taifex_csv("futDataDown", {"down_type": "1",
                "commodity_id": commodity,
                "queryStartDate": (today - timedelta(days=7)).strftime("%Y/%m/%d"),
                "queryEndDate": end.strftime("%Y/%m/%d")})
            night = [r for r in rs if (r.get("交易日期") or "").strip() == date
                     and (r.get("交易時段") or "").strip() == "盤後"
                     and re.fullmatch(r"\d{6}", (r.get("到期月份(週別)") or "").strip())]
            if not night:
                return None
            night.sort(key=lambda r: r["到期月份(週別)"].strip())
            row = night[0]
            exp = row["到期月份(週別)"].strip()
            day = [r for r in rs if (r.get("交易時段") or "").strip() == "一般"
                   and (r.get("到期月份(週別)") or "").strip() == exp
                   and (r.get("交易日期") or "").strip() < date]
            ref = None
            if day:
                day.sort(key=lambda r: r["交易日期"])
                ref = fnum(day[-1].get("結算價")) or fnum(day[-1].get("收盤價"))
            close = fnum(row.get("收盤價"))
            return {"close": close, "ref": ref,
                    "chg": (close - ref) if ref else fnum(row.get("漲跌價")),
                    "pct": ((close - ref) / ref * 100) if ref else fnum(row.get("漲跌%"))}
        except Exception:
            pass
        # www 被擋時價格退 OpenAPI DailyMarketReportFut 盤後列（歸屬日須符）
        try:
            oa = json.loads(fetch(
                "https://openapi.taifex.com.tw/v1/DailyMarketReportFut"))
            cands = [r for r in oa
                     if str(r.get("Contract", "")).strip() == commodity
                     and str(r.get("TradingSession", "")).strip() == "盤後"
                     and str(r.get("Date", "")).strip() == date.replace("/", "")
                     and re.fullmatch(r"\d{6}",
                                      str(r.get("ContractMonth(Week)", "")).strip())]
            if not cands:
                return None
            cands.sort(key=lambda r: str(r["ContractMonth(Week)"]))
            r = cands[0]
            return {"close": fnum(r.get("Last")), "ref": None,
                    "chg": fnum(r.get("Change")),
                    "pct": fnum(str(r.get("%", "")).replace("%", ""))}
        except Exception:
            return None
    data = {"date": date, "txf": txf, "mxf": mxf, "tmf": tmf, "opt": opt,
            "tx": price("TX"), "cdf": price("CDF")}
    return data, date.replace("/", ""), len(txf) + len(mxf) + len(tmf) + len(opt)

PACKS = (("inst", gen_inst, "inst_latest.json"),
         ("index_k", gen_index_k, "index_k.json"),
         ("revenue", gen_revenue, "revenue_latest.json"),
         ("intraday_taiex", gen_intraday_taiex, "intraday_taiex.json"),
         ("intraday_otc", gen_intraday_otc, "intraday_otc.json"),
         ("intraday_txf_day", gen_intraday_txf(False), "intraday_txf_day.json"),
         ("intraday_txf_night", gen_intraday_txf(True), "intraday_txf_night.json"),
         ("chips_night", gen_chips_night, "chips_night.json"))

def pack_data_date(name, data):
    """從 pack 內容本身推資料日期（manifest 缺失/不一致時用）。"""
    try:
        if name == "inst": return str(data["date"])
        if name == "revenue": return str(data["ym"])
        if name == "index_k":
            return max(data["taiex"][-1]["date"], data["otc"][-1]["date"]).replace("-", "")
        if name == "chips_night": return str(data["date"]).replace("/", "")
        if name.startswith("intraday_"):
            return data["sessions"][-1]["date"].replace("-", "")
    except Exception:
        pass
    return ""

def pack_rows(name, data):
    try:
        if name == "index_k": return len(data["taiex"]) + len(data["otc"])
        if name == "chips_night":
            return sum(len(data[k]) for k in ("txf", "mxf", "tmf", "opt"))
        if name.startswith("intraday_"):
            return sum(len(s["points"]) for s in data["sessions"])
        return len(data["rows"])
    except Exception:
        return 0

def merge_index_volumes(new, old):
    """新包某日量抓不到（null）時以舊包同日量補齊，不讓量被洗掉。"""
    for key in ("taiex", "otc"):
        old_v = {r["date"]: r.get("v") for r in old.get(key, [])}
        for r in new.get(key, []):
            if r.get("v") is None and old_v.get(r["date"]) is not None:
                r["v"] = old_v[r["date"]]
    return new

def entry_for(fname, text, data_date, rows, updated_at):
    return {"file": fname, "dataDate": data_date, "rows": rows,
            "bytes": len(text.encode("utf-8")),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "fnv1a": fnv1a(text), "updatedAt": updated_at}

def main(out_dir=None, gens=None, only=None):
    out = Path(out_dir) if out_dir else default_out()
    out.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(TPE).isoformat(timespec="seconds")
    old_manifest = {}
    mf_path = out / "manifest.json"
    if mf_path.is_file():
        try:
            old_manifest = json.loads(mf_path.read_text(encoding="utf-8"))
        except Exception:
            old_manifest = {}
    old_packs = old_manifest.get("packs") or {}
    gen_map = dict(gens) if gens else {n: g for n, g, _ in PACKS}

    packs, changed, warnings = {}, [], []
    for name, _gen, fname in PACKS:
        fpath = out / fname
        old_text = fpath.read_text(encoding="utf-8") if fpath.is_file() else None
        old_data = None
        if old_text:
            try: old_data = json.loads(old_text)
            except Exception: old_data = None
        old_entry = old_packs.get(name) or {}
        old_date = old_entry.get("dataDate") or (
            pack_data_date(name, old_data) if old_data else "")

        def keep_old(reason):
            if old_text is None or old_data is None:
                # 無舊包（如台指日盤首次收集前）：跳過此包不擋其他包，
                # manifest 不列此包，app 自動略過，下次排程再試
                warnings.append(f"{name}: {reason}，無舊包先跳過")
                print(f"::warning::{name} {reason}，無舊包先跳過")
                return
            warnings.append(f"{name}: {reason}，保留舊包 dataDate={old_date}")
            print(f"::warning::{name} {reason}，保留舊包 dataDate={old_date}")
            packs[name] = entry_for(fname, old_text, old_date,
                                    pack_rows(name, old_data),
                                    old_entry.get("updatedAt") or now_iso)

        if only and name not in only and old_text is not None and old_data is not None:
            # 本次排程不跑此包（如 05:10 只收分時）：原樣保留條目
            packs[name] = entry_for(fname, old_text, old_date,
                                    pack_rows(name, old_data),
                                    old_entry.get("updatedAt") or now_iso)
            print(name, old_date, "skipped (not in --only)")
            continue
        try:
            try:
                data, data_date, rows = gen_map[name](old_data)
            except TypeError:
                data, data_date, rows = gen_map[name]()
        except Exception as e:  # noqa: BLE001
            keep_old(f"抓取失敗（{e}）")
            continue
        if old_date and str(data_date) < str(old_date):
            keep_old(f"新資料日期 {data_date} 比舊包 {old_date} 舊")
            continue
        if old_data and rows < pack_rows(name, old_data) * 0.8:
            keep_old(f"新包 rows={rows} 明顯少於舊包 {pack_rows(name, old_data)}")
            continue
        if name == "index_k" and old_data:
            data = merge_index_volumes(data, old_data)
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        if old_text == text:
            packs[name] = entry_for(fname, text, str(data_date), rows,
                                    old_entry.get("updatedAt") or now_iso)
            print(name, data_date, rows, "unchanged")
            continue
        fpath.write_text(text, encoding="utf-8")
        packs[name] = entry_for(fname, text, str(data_date), rows, now_iso)
        changed.append(name)
        print(name, data_date, rows, packs[name]["bytes"], "updated")

    # manifest 只在 packs 條目真的變了才重寫（休市/無變化不動檔案）
    def strip_updated(p):
        return {k: {kk: vv for kk, vv in v.items() if kk != "updatedAt"}
                for k, v in (p or {}).items()}
    if strip_updated(packs) != strip_updated(old_packs):
        manifest = {"version": 1, "generatedAt": now_iso,
                    "note": "公開非敏感行情歷史小包（法人/指數K/月營收/分時備份），不含個人設定、自選或Key",
                    "packs": packs}
        mf_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=1),
                           encoding="utf-8")
        print("manifest updated", now_iso)
    else:
        print("manifest unchanged")

    # 自我驗證：manifest 與 pack 檔案 bytes/sha/fnv 一致才算完成
    mf = json.loads(mf_path.read_text(encoding="utf-8"))
    for name, _gen, fname in PACKS:
        if name not in mf["packs"]:
            continue
        text = (out / fname).read_text(encoding="utf-8")
        e = mf["packs"][name]
        assert e["bytes"] == len(text.encode("utf-8")), f"{name} bytes mismatch"
        assert e["sha256"] == hashlib.sha256(text.encode("utf-8")).hexdigest(), \
            f"{name} sha256 mismatch"
        assert e["fnv1a"] == fnv1a(text), f"{name} fnv1a mismatch"
        json.loads(text)
    print("verify ok; changed packs:", ",".join(changed) or "(none)",
          "; warnings:", len(warnings))
    return 0

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None, help="輸出目錄（預設自動判斷）")
    ap.add_argument("--only", default=None,
                    help="只跑指定包（逗號分隔，如 intraday_taiex,intraday_otc；"
                         "intraday 表示四個分時包）")
    args = ap.parse_args()
    only = None
    if args.only:
        only = set()
        for x in args.only.split(","):
            x = x.strip()
            if x == "intraday":
                only.update(n for n, _, _ in PACKS if n.startswith("intraday_"))
            elif x:
                only.add(x)
    sys.exit(main(out_dir=args.out, only=only))
