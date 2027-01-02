"use strict";
/* 大人籌碼 Windows x64 版 v9（Electron 殼）
 * 介面資產與手機版同源（內建 v262，之後走同一條熱更新：
 * Ed25519 簽章＋SHA-256 驗證通過才套用，標準同手機版）。
 * 原生橋接面（window.Native）逐項對照 Android MainActivity.Bridge，
 * 安全邊界對照 SecurityPolicy.java：主機白名單、標頭白名單、
 * store 鍵名規則、更新來源網域、檔案大小上限皆同。
 * Google Drive 備份/還原（v3）：系統瀏覽器 OAuth（loopback +
 * PKCE，桌面型 client）、token 以 safeStorage/DPAPI 加密、Drive
 * REST 與手機版同資料夾/檔名/保留 10 份/備份格式。drive.file
 * 可見範圍綁 OAuth client，手機備份在桌面找不到時走 Google
 * Picker 讓使用者選檔授權還原。
 * 桌面版不支援：Android PiP/重疊權限（YouTube 改開系統瀏覽器）、
 * APK 安裝更新
 * （appVersion 回報高版號，只套介面熱更新，不下載 APK）。
 */
let electronApi = null;
try {
  const e = require("electron");
  if (e && typeof e === "object" && e.app) electronApi = e;
} catch (e) { electronApi = null; }
const { app, BrowserWindow, ipcMain, dialog, shell, safeStorage, session, Menu, screen } =
  electronApi || {};
const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const zlib = require("zlib");
const crypto = require("crypto");

const BUILTIN_ASSET_VERSION = 262; // 殼v9 內建介面 v262（build 時由 project/assets/index.html 複製打包，須一致）
const SHELL_VERSION = 9;
const DESKTOP_VERSION_NAME = "Windows v" + SHELL_VERSION;
/* appVersion 版號刻意高於手機 versionCode：桌面版不裝 APK，
 * 檢查更新只會提示介面熱更新，不會誤觸下載安裝套件。 */
const DESKTOP_VERSION_CODE = 999999;
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/* ---------- SecurityPolicy 對照（與 Android 版一致） ---------- */
const ALLOWED_HOST_SUFFIXES = [
  "twse.com.tw", "tpex.org.tw", "taifex.com.tw", "cnyes.com",
  "histock.tw", "cmoney.tw", "yahoo.com", "naver.com",
  "sse.net.cn", "jpx.co.jp", "futunn.com", "faireconomy.media",
  "udn.com", "finnhub.io", "blave.org", "open-meteo.com", "fugle.tw",
];
const ALLOWED_EXACT_HOSTS = [
  "raw.githubusercontent.com", "cdn.jsdelivr.net", "raw.githack.com",
  "gh-proxy.com", "news.google.com", "openapi.taifex.com.tw",
  "www.taifex.com.tw", "challenges.cloudflare.com", "ipwho.is",
];
const UPDATE_HOSTS = [
  "raw.githubusercontent.com", "cdn.jsdelivr.net",
  "raw.githack.com", "gh-proxy.com",
];
const ALLOWED_HEADERS = new Set([
  "accept", "accept-language", "authorization", "content-type",
  "origin", "referer", "x-api-key", "x-version",
]);

function hostOf(url) {
  if (typeof url !== "string" || url.includes("\\")) return null;
  for (let i = 0; i < url.length; i++) {
    const c = url.charCodeAt(i);
    if (c <= 32 || c === 127) return null;
  }
  try {
    const u = new URL(url);
    if (u.protocol !== "https:") return null;
    if (u.username || u.password) return null;
    if (u.port && u.port !== "443") return null;
    return u.hostname ? u.hostname.toLowerCase() : null;
  } catch (e) { return null; }
}
function hostMatches(host, suffixes) {
  if (!host) return false;
  return suffixes.some(s => host === s || host.endsWith("." + s));
}
function isAllowedHttpUrl(url) {
  if (typeof url !== "string" || url.length > 4096) return false;
  const host = hostOf(url);
  if (!host) return false;
  if (ALLOWED_EXACT_HOSTS.includes(host)) return true;
  return hostMatches(host, ALLOWED_HOST_SUFFIXES);
}
function isAllowedUpdateUrl(url) {
  if (typeof url !== "string" || url.length > 4096) return false;
  const host = hostOf(url);
  return !!host && UPDATE_HOSTS.includes(host);
}
function isHttpsUrl(url) { return typeof url === "string" && !!hostOf(url); }
function isYouTubeUrl(url) {
  const host = typeof url === "string" ? hostOf(url) : null;
  return !!host && (host === "youtube.com" ||
    host.endsWith(".youtube.com") || host === "youtu.be");
}
function isValidStoreKey(key) {
  if (typeof key !== "string" || !key || key.length > 128) return false;
  if (key.endsWith("_key_enc")) return false;
  if (key.startsWith("drive_") || key.startsWith("hot_") ||
      key.startsWith("theme_") || key.startsWith("update_apk") ||
      key === "js_prefs_migrated" || key === "taifex_ua" ||
      key === "cert_check_exception") return false;
  for (let i = 0; i < key.length; i++) {
    const c = key.charCodeAt(i);
    if (c <= 32 || c === 127) return false;
  }
  return true;
}

/* ---------- Ed25519 更新簽章（公鑰同手機版 UpdateSignature） ---------- */
const UPDATE_PUBLIC_KEY_B64 = "IyvKq59wIh2AeQf9XmaNQOR53gwPq6aAcwN2MuVKU6k=";
let updatePubKey = null;
try {
  const raw = Buffer.from(UPDATE_PUBLIC_KEY_B64, "base64");
  // SPKI DER prefix for Ed25519 + raw 32-byte key
  const der = Buffer.concat([
    Buffer.from("302a300506032b6570032100", "hex"), raw]);
  updatePubKey = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
} catch (e) { updatePubKey = null; }
function edVerify(message, sigB64) {
  try {
    if (!updatePubKey || typeof sigB64 !== "string" || sigB64.length > 128)
      return false;
    const sig = Buffer.from(sigB64.trim(), "base64");
    if (sig.length !== 64) return false;
    return crypto.verify(null, Buffer.from(message, "utf8"), updatePubKey, sig);
  } catch (e) { return false; }
}
function normSha(v) {
  const s = String(v || "").trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(s) ? s : "";
}
function verifyAssetSig(version, sha256, sig) {
  return edVerify("da-ren-chou-ma asset v" + version + " sha256:" + sha256, sig);
}
function verifyApkSig(versionCode, sha256, sig) {
  return edVerify("da-ren-chou-ma apk v" + versionCode + " sha256:" + sha256, sig);
}
function metaField(name, value) {
  const v = value == null ? "" : String(value);
  return name + "=" + Buffer.byteLength(v, "utf8") + ":" + v + "\n";
}
function verifyMetaSig(versionCode, versionName, notes, assetVersion,
    assetNotes, apkUrl, assetUrl, apkSha256, assetSha256, sig) {
  const msg = "da-ren-chou-ma meta v1\n" +
    metaField("versionCode", String(versionCode)) +
    metaField("versionName", versionName) +
    metaField("notes", notes) +
    metaField("assetVersion", String(assetVersion)) +
    metaField("assetNotes", assetNotes) +
    metaField("apkUrl", apkUrl) +
    metaField("assetUrl", assetUrl) +
    metaField("apkSha256", apkSha256) +
    metaField("assetSha256", assetSha256);
  return edVerify(msg, sig);
}

/* v208 Windows 殼更新簽章：version.json windows 欄位獨立簽章
 * （canonical 同 sign_update.py windows_message），介面顯示殼
 * 下載載點前先經此橋驗章，竄改鏡像換不了載點/SHA。 */
function verifyWindowsSig(shellVersion, downloadUrl, sha256, size, sig) {
  const msg = "da-ren-chou-ma windows v1\n" +
    metaField("shellVersion", String(shellVersion)) +
    metaField("downloadUrl", downloadUrl) +
    metaField("sha256", sha256) +
    metaField("size", String(size));
  return edVerify(msg, sig);
}

/* ---------- 本機儲存（設定 JSON＋safeStorage 加密 Key） ---------- */
if (app) app.setName("da-ren-chou-ma");
let storeData = { js: {}, secrets: {}, hot: { version: 0, prev: 0,
  bootPending: false, bootFails: 0 }, win: null,
  drive: { account: "", lastBackup: 0, lastRestore: 0 } };
let storeFile = null, saveTimer = null;
function loadStore() {
  storeFile = path.join(app.getPath("userData"), "store.json");
  try {
    const parsed = JSON.parse(fs.readFileSync(storeFile, "utf8"));
    if (parsed && typeof parsed === "object") {
      if (parsed.js && typeof parsed.js === "object") storeData.js = parsed.js;
      if (parsed.secrets && typeof parsed.secrets === "object")
        storeData.secrets = parsed.secrets;
      if (parsed.hot && typeof parsed.hot === "object")
        storeData.hot = Object.assign(storeData.hot, parsed.hot);
      if (parsed.win && typeof parsed.win === "object") storeData.win = parsed.win;
      if (parsed.drive && typeof parsed.drive === "object")
        storeData.drive = Object.assign(storeData.drive, parsed.drive);
    }
  } catch (e) { /* first run / corrupt -> start clean, never crash */ }
}
function saveStoreNow() {
  if (!storeFile) return;
  try {
    const tmp = storeFile + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(storeData), "utf8");
    fs.renameSync(tmp, storeFile);
  } catch (e) { /* disk full etc: keep running, next change retries */ }
}
function saveStoreSoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; saveStoreNow(); }, 300);
}
function secretSet(name, value) {
  if (typeof value === "string" && value.length > 4096) return "key too long";
  if (!value) { delete storeData.secrets[name]; saveStoreSoon(); return "ok"; }
  let enc = null;
  try {
    if (safeStorage.isEncryptionAvailable())
      enc = safeStorage.encryptString(String(value)).toString("base64");
  } catch (e) { enc = null; }
  if (!enc) return "此電腦無法使用系統加密儲存（safeStorage/DPAPI 不可用），Key 未儲存";
  storeData.secrets[name] = enc;
  saveStoreSoon();
  return "ok";
}
function secretGet(name) {
  const enc = storeData.secrets[name];
  if (!enc) return "";
  try { return safeStorage.decryptString(Buffer.from(enc, "base64")); }
  catch (e) { return ""; }
}

/* ---------- HTTP 橋接（主程序抓取，繞 CORS；白名單同手機版） ---------- */
const httpBodies = new Map(); // id -> {body, ts}
function putHttpBody(id, body) {
  const now = Date.now();
  for (const [k, v] of httpBodies) {
    const ttl = k === "drive_restore" ? 600000 : 120000;
    if (now - v.ts > ttl && k !== id) httpBodies.delete(k);
  }
  httpBodies.set(id, { body, ts: now });
}
let mainWin = null;
function evalJs(code) {
  if (!mainWin || mainWin.isDestroyed()) return;
  mainWin.webContents.executeJavaScript(code, true).catch(() => {});
}
function jsCallback(id, status, body) {
  putHttpBody(id, body);
  evalJs("window.__httpCb && window.__httpCb(" + JSON.stringify(id) +
    "," + (status | 0) + "," + body.length + ")");
}
let httpInFlight = 0;
const httpQueue = [];
function httpGateAcquire() {
  return new Promise(res => {
    if (httpInFlight < 6) { httpInFlight++; res(); }
    else httpQueue.push(res);
  });
}
function httpGateRelease() {
  const next = httpQueue.shift();
  if (next) next(); else httpInFlight = Math.max(0, httpInFlight - 1);
}
/* One request with manual redirect handling: every hop re-validated
 * against the allowlist, Authorization/Cookie stripped cross-host. */
function fetchChecked(url, method, headers, payload, allowFn, timeoutMs,
    maxBytes) {
  return new Promise((resolve, reject) => {
    let current = url, hops = 0;
    const attempt = () => {
      if (!allowFn(current)) { reject(new Error("blocked url")); return; }
      const u = new URL(current);
      const req = https.request({
        protocol: "https:", hostname: u.hostname, port: 443,
        path: u.pathname + u.search, method,
        headers, timeout: timeoutMs,
      }, res => {
        const status = res.statusCode || 0;
        if ([301, 302, 303, 307, 308].includes(status) &&
            res.headers.location && hops < 5) {
          res.resume();
          let next;
          try { next = new URL(res.headers.location, current).toString(); }
          catch (e) { reject(new Error("bad redirect")); return; }
          if (!allowFn(next)) { reject(new Error("blocked redirect")); return; }
          if (new URL(next).hostname !== u.hostname) {
            for (const k of Object.keys(headers))
              if (/^(authorization|cookie|x-api-key)$/i.test(k)) delete headers[k]; // 殼v7 跨主機一併清 x-api-key
          }
          if (status === 303 || ((status === 301 || status === 302) && /^POST$/i.test(method))) {
            method = "GET"; payload = null; // v253 殼v8 Gemini P2：301/302 POST 轉 GET 同原生殼
            for (const k of Object.keys(headers))
              if (/^(content-type|content-length)$/i.test(k)) delete headers[k];
          }
          current = next; hops++;
          attempt();
          return;
        }
        const chunks = [];
        let total = 0;
        let stream = res;
        const enc = String(res.headers["content-encoding"] || "");
        if (/gzip/i.test(enc)) stream = res.pipe(zlib.createGunzip());
        else if (/deflate/i.test(enc)) stream = res.pipe(zlib.createInflate());
        else if (/br/i.test(enc)) stream = res.pipe(zlib.createBrotliDecompress());
        stream.on("data", c => {
          total += c.length;
          if (total > maxBytes) {
            req.destroy();
            reject(new Error("response too large"));
            return;
          }
          chunks.push(c);
        });
        stream.on("end", () => resolve({
          status, buffer: Buffer.concat(chunks),
          headers: res.headers, finalUrl: current,
        }));
        // 解壓/串流錯誤時銷毀底層請求，避免來源繼續下載佔用連線；
        // reject 重複呼叫無副作用（Promise 只結算一次）。
        const onStreamError = e => { req.destroy(); reject(e); };
        stream.on("error", onStreamError);
        if (stream !== res) res.on("error", onStreamError); // pipe 不轉發源頭錯誤
      });
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    };
    attempt();
  });
}
async function taifexCookieHeader(url) {
  try {
    if (new URL(url).hostname !== "www.taifex.com.tw") return null;
    // 殼v9：驗證窗在 persist:taifex-verify partition 過 Cloudflare，
    // cf_clearance 存在該 session 而非 defaultSession（舊版只讀 default，
    // 直抓永遠帶不到驗證 cookie）。兩邊合併、同名以驗證 partition 優先，
    // cf_clearance 亦然；任一邊讀取失敗不拖垮另一邊。
    const readCookies = async (sess) => {
      try { return sess ? await sess.cookies.get({ url }) : []; }
      catch (e) { return []; }
    };
    const [defCookies, verifyCookies] = await Promise.all([
      readCookies(session.defaultSession),
      readCookies(session.fromPartition("persist:taifex-verify")),
    ]);
    const byName = new Map();
    for (const c of defCookies) byName.set(c.name, c.value);
    for (const c of verifyCookies) byName.set(c.name, c.value);
    if (!byName.has("cf_clearance")) return null;
    return [...byName.entries()].map(([k, v]) => k + "=" + v).join("; ");
  } catch (e) { return null; }
}
async function doHttp(id, url, headersJson, postBody, charset) {
  if (!isAllowedHttpUrl(url)) { jsCallback(id, 0, "blocked url"); return; }
  if (postBody != null && postBody.length > 1000000) {
    jsCallback(id, 0, "body too large"); return;
  }
  await httpGateAcquire();
  try {
    const headers = {
      "User-Agent": UA,
      "Accept": "application/json,text/html,*/*",
    };
    const ck = await taifexCookieHeader(url);
    if (ck) headers["Cookie"] = ck;
    if (headersJson) {
      try {
        const h = JSON.parse(headersJson);
        for (const k of Object.keys(h))
          if (ALLOWED_HEADERS.has(k.toLowerCase())) headers[k] = String(h[k]);
      } catch (e) { /* ignore bad headers json like Android */ }
    }
    let payload = null;
    if (postBody != null) {
      if (!Object.keys(headers).some(k => k.toLowerCase() === "content-type"))
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8";
      payload = Buffer.from(postBody, "utf8");
      headers["Content-Length"] = String(payload.length);
    }
    const r = await fetchChecked(url, postBody != null ? "POST" : "GET",
      headers, payload, isAllowedHttpUrl, 35000, 32 * 1024 * 1024);
    let body;
    try {
      body = new TextDecoder(charset || "utf-8").decode(r.buffer);
    } catch (e) {
      body = new TextDecoder("utf-8").decode(r.buffer);
    }
    if (body.length > 16000000) { jsCallback(id, 0, "response too large"); return; }
    jsCallback(id, r.status, body);
  } catch (e) {
    jsCallback(id, 0, String(e && e.message || e));
  } finally { httpGateRelease(); }
}

/* ---------- 熱更新介面（同手機版標準：簽章＋SHA＋版本標記） ---------- */
function hotFile() {
  return path.join(app.getPath("userData"), "hot-index.html");
}
function hotPrevFile() {
  return path.join(app.getPath("userData"), "hot-index.prev.html");
}
function validAssetText(text, expectVersion) {
  if (typeof text !== "string" || text.length < 50000 ||
      text.length > 5000000) return false;
  if (!text.includes("大人籌碼") || !text.includes("ASSET_VERSION"))
    return false;
  if (expectVersion > 0 &&
      !new RegExp("\\bASSET_VERSION\\s*=\\s*" + expectVersion + "\\b")
        .test(text)) return false;
  return true;
}
function hotCb(state, msg) {
  evalJs("window.__hotCb && window.__hotCb(" + JSON.stringify(state) +
    "," + JSON.stringify(msg) + ")");
}
function disableHotAsset(notify) {
  try {
    const ver = storeData.hot.version || 0;
    if (ver > 0) storeData.hot.prev = ver;
    storeData.hot.version = 0;
    storeData.hot.bootPending = false;
    storeData.hot.bootFails = 0;
    if (fs.existsSync(hotFile()))
      fs.renameSync(hotFile(), hotPrevFile());
    saveStoreNow();
  } catch (e) {}
  if (notify) hotCb("error", "熱更新介面載入失敗，已自動還原內建介面");
}
let loadingHotAsset = false, hotWatchdog = null, hotApplying = false;
function builtinPath() { return path.join(__dirname, "index.html"); }
function loadBuiltin() {
  loadingHotAsset = false;
  if (hotWatchdog) { clearTimeout(hotWatchdog); hotWatchdog = null; }
  if (mainWin && !mainWin.isDestroyed())
    mainWin.loadFile(builtinPath()).catch(() => {});
}
function loadApp() {
  if (!mainWin || mainWin.isDestroyed()) return;
  try {
    const ver = storeData.hot.version || 0;
    if (ver > 0 && ver <= BUILTIN_ASSET_VERSION) {
      disableHotAsset(false);
    } else if (ver > BUILTIN_ASSET_VERSION && fs.existsSync(hotFile())) {
      const text = fs.readFileSync(hotFile(), "utf8");
      if (validAssetText(text, ver)) {
        let fails = storeData.hot.bootFails || 0;
        if (storeData.hot.bootPending) fails++;
        if (fails >= 2) {
          disableHotAsset(false);
          dialog.showMessageBox(mainWin, { type: "warning",
            message: "熱更新介面載入失敗，已自動還原內建介面" }).catch(() => {});
        } else {
          storeData.hot.bootPending = true;
          storeData.hot.bootFails = fails;
          saveStoreNow();
          loadingHotAsset = true;
          if (hotWatchdog) clearTimeout(hotWatchdog);
          hotWatchdog = setTimeout(() => {
            if (loadingHotAsset) { disableHotAsset(false); loadBuiltin(); }
          }, 8000);
          mainWin.loadFile(hotFile()).catch(() => {
            disableHotAsset(false); loadBuiltin();
          });
          return;
        }
      } else {
        disableHotAsset(false);
      }
    } else if (ver > 0) {
      disableHotAsset(false);
    }
  } catch (e) { disableHotAsset(false); }
  loadBuiltin();
}
async function applyHotAssetSigned(url, version, sha256, signature) {
  if (!isAllowedUpdateUrl(url)) {
    hotCb("error", "熱更新來源不在允許網域，已拒絕"); return;
  }
  const sha = normSha(sha256);
  if (!sha) { hotCb("error", "熱更新未提供有效的 SHA-256，已拒絕"); return; }
  if (!verifyAssetSig(version, sha, signature)) {
    hotCb("error", "熱更新簽章驗證失敗，未套用"); return;
  }
  const appliedVer = storeData.hot.version || 0;
  if (version === appliedVer && version > BUILTIN_ASSET_VERSION &&
      fs.existsSync(hotFile()) &&
      validAssetText(fs.readFileSync(hotFile(), "utf8"), version)) {
    hotCb("applied", "介面更新 v" + version + " 已套用"); return;
  }
  if (version <= BUILTIN_ASSET_VERSION || version < appliedVer) {
    hotCb("error", "熱更新版本未較新，已拒絕"); return;
  }
  if (hotApplying) { hotCb("error", "熱更新進行中，請稍候"); return; }
  hotApplying = true;
  const tmp = path.join(app.getPath("userData"), "hot-index.tmp.html");
  try {
    const r = await fetchChecked(url, "GET",
      { "User-Agent": "DaRenChouMa-Updater" }, null,
      isAllowedUpdateUrl, 30000, 3000000);
    if (r.status < 200 || r.status >= 300) {
      hotCb("error", "下載失敗 HTTP " + r.status); return;
    }
    hotCb("downloading", "下載完成，驗證中…");
    const text = r.buffer.toString("ascii").replace(/\s+/g, "");
    let gz;
    try { gz = Buffer.from(text, "base64"); }
    catch (e) { hotCb("error", "熱更新檔解碼失敗"); return; }
    let htmlBuf;
    try { htmlBuf = zlib.gunzipSync(gz, { maxOutputLength: 5000000 }); }
    catch (e) { hotCb("error", "熱更新檔解壓失敗"); return; }
    const actual = crypto.createHash("sha256").update(htmlBuf).digest("hex");
    if (actual !== sha) {
      hotCb("error", "熱更新 SHA-256 雜湊驗證失敗，未套用"); return;
    }
    const html = htmlBuf.toString("utf8");
    if (!validAssetText(html, version)) {
      hotCb("error", "熱更新內容驗證失敗，未套用"); return;
    }
    fs.writeFileSync(tmp, htmlBuf);
    const curVer = storeData.hot.version || 0;
    if (fs.existsSync(hotFile())) {
      fs.renameSync(hotFile(), hotPrevFile());
      storeData.hot.prev = curVer;
    }
    fs.renameSync(tmp, hotFile());
    storeData.hot.version = version;
    storeData.hot.bootPending = false;
    storeData.hot.bootFails = 0;
    saveStoreNow();
    hotCb("applied", "介面更新 v" + version + " 已套用");
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch (e2) {}
    hotCb("error", "熱更新失敗：" + String(e && e.message || e));
  } finally { hotApplying = false; }
}

/* ---------- 期交所驗證窗（隔離視窗，無橋接；白名單兩主機） ---------- */
let verifyWin = null, verifyTimer = null, verifyDone = true;
function verifyHostAllowed(url) {
  const host = hostOf(url);
  return host === "www.taifex.com.tw" || host === "challenges.cloudflare.com";
}
function closeVerify(state, msg) {
  if (verifyDone) return;
  verifyDone = true;
  if (verifyTimer) { clearInterval(verifyTimer); verifyTimer = null; }
  // 殼v7 只清驗證窗專屬 session 的攔截器，不動 defaultSession 全域攔截器
  try { session.fromPartition("persist:taifex-verify").webRequest.onBeforeRequest(null); } catch (e) {}
  const w = verifyWin; verifyWin = null;
  if (w && !w.isDestroyed()) w.close();
  evalJs("window.__taifexVerifyCb && window.__taifexVerifyCb(" +
    JSON.stringify(state) + "," + JSON.stringify(msg) + ")");
}
function openTaifexVerify(start, end) {
  const re = /^\d{4}\/\d{2}\/\d{2}$/;
  if (!re.test(String(start || "")) || !re.test(String(end || ""))) {
    evalJs("window.__taifexVerifyCb && window.__taifexVerifyCb(" +
      JSON.stringify("error") + "," +
      JSON.stringify("驗證日期格式不正確") + ")");
    return;
  }
  if (verifyWin && !verifyWin.isDestroyed()) { verifyWin.focus(); return; }
  verifyDone = false;
  verifyWin = new BrowserWindow({
    width: 980, height: 760, title: "期交所驗證（夜盤三大法人）",
    parent: mainWin || undefined, autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true, nodeIntegration: false, sandbox: true,
      session: session.fromPartition("persist:taifex-verify"), // 殼v7 專屬 session，攔截器不影響主視窗
      // 刻意不掛 preload：驗證窗沒有 Native 橋接，拿不到 Key/設定
    },
  });
  const wc = verifyWin.webContents;
  wc.setUserAgent(UA); // 與直抓橋接同 UA，cf_clearance 才對得上
  wc.setWindowOpenHandler(() => ({ action: "deny" }));
  wc.on("will-navigate", (ev, url) => {
    if (!verifyHostAllowed(url)) ev.preventDefault();
  });
  wc.session.webRequest.onBeforeRequest(
    { urls: ["https://*/*", "http://*/*"] }, (details, cb) => {
      // 只攔驗證窗自己的請求（webContentsId 比對），主視窗不受影響
      if (details.webContentsId === wc.id && !verifyHostAllowed(details.url))
        cb({ cancel: true });
      else cb({});
    });
  verifyWin.on("closed", () => {
    verifyWin = null;
    if (!verifyDone) closeVerify("cancelled", "已取消驗證");
  });
  verifyWin.loadURL("https://www.taifex.com.tw/cht/3/futContractsDateAh")
    .catch(() => closeVerify("error", "載入期交所驗證頁失敗")); // 殼 v4：釋放 timer/關窗（closeVerify 先設 verifyDone，closed 事件不重入；已取消時直接 return）
  const deadline = Date.now() + 150000;
  let fetching = false;
  verifyTimer = setInterval(async () => {
    if (!verifyWin || verifyWin.isDestroyed() || verifyDone) return;
    if (Date.now() > deadline) {
      closeVerify("timeout", "期交所驗證逾時，請稍後再試");
      return;
    }
    try {
      if (fetching) {
        const out = await wc.executeJavaScript("(window.__cfResult||'')", true);
        if (out) {
          let ok = false;
          try { ok = !!JSON.parse(out).ok; } catch (e) {}
          closeVerify(ok ? "ok" : "error", out);
        }
        return;
      }
      const state = await wc.executeJavaScript(
        "(function(){try{var t=(document.body&&document.body.innerText)||'';" +
        "if(location.hostname!=='www.taifex.com.tw')return'challenge';" +
        "if(/安全驗證|Just a moment|正在驗證/.test(t))return'challenge';" +
        "if(document.querySelector('iframe[src*=\\\"challenges.cloudflare.com\\\"]')" +
        "&&!/送出查詢|期貨契約/.test(t))return'challenge';" +
        "return /送出查詢|期貨契約|三大法人/.test(t)?'ready':'wait';" +
        "}catch(e){return'wait'}})()", true);
      if (state === "ready") {
        fetching = true;
        const js = "(function(){window.__cfResult='';" +
          "var jobs=[['txf','futContractsDateAhDown','TXF']," +
          "['mxf','futContractsDateAhDown','MXF']," +
          "['tmf','futContractsDateAhDown','TMF']," +
          "['opt','callsAndPutsDateAhDown','TXO']];" +
          "var out={ok:true};var i=0;" +
          "function next(){if(i>=jobs.length){" +
          "window.__cfResult=JSON.stringify(out);return;}" +
          "var j=jobs[i++];" +
          "var body='commodityId='+encodeURIComponent(j[2])" +
          "+'&queryEndDate='+encodeURIComponent(" + JSON.stringify(end) + ")" +
          "+'&queryStartDate='+encodeURIComponent(" + JSON.stringify(start) + ");" +
          "fetch('/cht/3/'+j[1],{method:'POST',credentials:'include'," +
          "headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body})" +
          ".then(function(r){if(!r.ok)throw new Error('HTTP '+r.status);" +
          "return r.arrayBuffer();})" +
          ".then(function(buf){if(buf.byteLength>600000)throw new Error('too large');" +
          "var txt=new TextDecoder('big5').decode(buf);" +
          "if(txt.trimStart().charAt(0)==='<')throw new Error('not csv');" +
          "out[j[0]]=txt;setTimeout(next,900);})" +
          ".catch(function(e){window.__cfResult=JSON.stringify(" +
          "{ok:false,error:String(e&&e.message||e)});});}" +
          "next();})()";
        await wc.executeJavaScript(js, true);
      }
    } catch (e) { /* page navigating; next tick retries */ }
  }, 1200);
}

/* ---------- 檔案備份/還原＋Google Drive ---------- */
function driveCb(state, msg, len) {
  evalJs("window.__driveCb && window.__driveCb(" + JSON.stringify(state) +
    "," + JSON.stringify(msg) +
    (len != null ? "," + (len | 0) : "") + ")");
}
/* ---------- Google Drive 備份/還原（v3，桌面 OAuth） ----------
 * 流程：系統瀏覽器開 Google 授權頁 → 127.0.0.1 loopback redirect
 * → PKCE 換 token。scope 與手機版相同 drive.file/openid/email/
 * profile；資料夾「大人籌碼備份」、檔名 da-ren-chou-ma-settings-
 * 時間.json、保留最近 10 份、備份 JSON 格式全同手機版（JS 組的
 * 白名單設定，含可選 Key 密碼加密）。
 * 已登入（refresh token 在）備份/還原靜默續期不跳畫面；首次、
 * 登出後、切換帳號才跳官方選帳號＋同意（使用者既定偏好）。
 * token 以 safeStorage/DPAPI 加密存 store.json secrets，不明文。
 *
 * 前提：需要「桌面應用程式」型 OAuth client（Android client 不能
 * 用於 loopback）。專案尚無此 client 時，把 client id/secret 填入
 * %APPDATA%\da-ren-chou-ma\google-oauth.json 即可用（首次點備份
 * 會自動產生範本檔並明示路徑）；桌面 client secret 非機密，
 * 仍以 PKCE 為主、secret 不寫死進程式包。
 *
 * drive.file 可見範圍綁 OAuth client：手機（Android client）建的
 * 備份，桌面（桌面 client）用 files.list 可能看不到，反之亦然。
 * 桌面還原找不到備份時改走 Google Picker（trigger_onepick），
 * 使用者親自選手機備份檔授權後下載還原；手機還原桌面備份需
 * 手機版之後加 Picker（本版未做，明示於使用說明）。
 */
const GOOGLE_DESKTOP_CLIENT_ID = ""; // 填入後免設定檔（目前留空）
const GOOGLE_DESKTOP_CLIENT_SECRET = "";
const DRIVE_SCOPES = "https://www.googleapis.com/auth/drive.file " +
  "openid email profile";
const DRIVE_FOLDER_NAME = "大人籌碼備份";
const DRIVE_KEEP = 10;
let driveBusy = false;

function driveConfigPath() {
  return path.join(app.getPath("userData"), "google-oauth.json");
}
function driveClientConfig() {
  let id = GOOGLE_DESKTOP_CLIENT_ID, secret = GOOGLE_DESKTOP_CLIENT_SECRET;
  try {
    const cfg = JSON.parse(fs.readFileSync(driveConfigPath(), "utf8"));
    if (cfg && typeof cfg.clientId === "string" && cfg.clientId.trim())
      id = cfg.clientId.trim();
    if (cfg && typeof cfg.clientSecret === "string" && cfg.clientSecret.trim())
      secret = cfg.clientSecret.trim();
  } catch (e) { /* no config file yet */ }
  const valid = /^[A-Za-z0-9._-]+\.apps\.googleusercontent\.com$/.test(id);
  return { id: valid ? id : "", secret: secret || "", configured: valid };
}
function driveEnsureConfigTemplate() {
  try {
    if (!fs.existsSync(driveConfigPath()))
      fs.writeFileSync(driveConfigPath(), JSON.stringify({
        clientId: "在此貼上桌面應用程式 OAuth client id",
        clientSecret: "在此貼上 client secret",
      }, null, 2), "utf8");
  } catch (e) {}
}
function driveNeedsClientMsg() {
  driveEnsureConfigTemplate();
  return "桌面版 Drive 尚未設定 OAuth client：請在 Google Cloud Console" +
    "（與手機版同一專案）→ Google Auth platform → Clients → 建立" +
    "「桌面應用程式」client，把 client id 與 secret 填入 " +
    driveConfigPath() + " 後再按一次備份/還原。" +
    "在此之前可用系統存檔／選檔備份。";
}

/* token 加密儲存（safeStorage/DPAPI；不可用時拒存，不明文） */
function driveSaveTokens(tok) {
  try {
    if (!safeStorage.isEncryptionAvailable()) return false;
    storeData.secrets.drive_tokens =
      safeStorage.encryptString(JSON.stringify(tok)).toString("base64");
    saveStoreNow();
    return true;
  } catch (e) { return false; }
}
function driveLoadTokens() {
  const enc = storeData.secrets.drive_tokens;
  if (!enc) return null;
  try {
    const tok = JSON.parse(
      safeStorage.decryptString(Buffer.from(enc, "base64")));
    return tok && (tok.access || tok.refresh) ? tok : null;
  } catch (e) { return null; }
}
function driveClearTokens() {
  delete storeData.secrets.drive_tokens;
  storeData.drive.account = "";
  saveStoreNow();
}

/* PKCE + 授權 URL（純函數，probe 驗證） */
function b64url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}
function pkcePair() {
  const verifier = b64url(crypto.randomBytes(48));
  const challenge = b64url(
    crypto.createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}
function buildAuthUrl(o) {
  const q = new URLSearchParams({
    client_id: o.clientId,
    redirect_uri: o.redirectUri,
    response_type: "code",
    scope: o.picker ? "https://www.googleapis.com/auth/drive.file"
      : DRIVE_SCOPES,
    access_type: "offline",
    state: o.state,
    code_challenge: o.challenge,
    code_challenge_method: "S256",
  });
  if (o.picker) {
    q.set("prompt", "consent");
    q.set("trigger_onepick", "true");
    q.set("mimetypes", "application/json");
  } else {
    q.set("prompt", o.prompt || "select_account consent");
    if (o.loginHint) q.set("login_hint", o.loginHint);
  }
  return "https://accounts.google.com/o/oauth2/v2/auth?" + q.toString();
}
function isAllowedDriveUrl(url) {
  const host = hostOf(url);
  if (!host) return false;
  if (["www.googleapis.com", "upload.googleapis.com",
       "oauth2.googleapis.com", "openidconnect.googleapis.com"]
      .includes(host)) return true;
  return hostMatches(host,
    ["googleusercontent.com", "usercontent.google.com"]);
}
async function driveHttp(method, url, token, contentType, payload) {
  const headers = { "User-Agent": UA, Accept: "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  if (contentType) headers["Content-Type"] = contentType;
  if (payload) headers["Content-Length"] = String(payload.length);
  const r = await fetchChecked(url, method, headers, payload || null,
    isAllowedDriveUrl, 30000, 4 * 1024 * 1024);
  return { status: r.status, body: r.buffer.toString("utf8") };
}
function driveErrText(head, r) {
  let detail = "";
  try {
    const err = JSON.parse(r.body).error;
    if (err) detail = typeof err === "string" ? err
      : (err.message || err.status || "");
  } catch (e) {}
  if (!detail && r.body) detail = r.body.slice(0, 160);
  return head + " HTTP " + r.status + (detail ? "：" + detail : "");
}
async function tokenRequest(params) {
  const cfg = driveClientConfig();
  const body = Buffer.from(new URLSearchParams(
    Object.assign({ client_id: cfg.id }, cfg.secret
      ? { client_secret: cfg.secret } : {}, params)).toString(), "utf8");
  const r = await driveHttp("POST", "https://oauth2.googleapis.com/token",
    null, "application/x-www-form-urlencoded", body);
  let obj = null;
  try { obj = JSON.parse(r.body); } catch (e) {}
  if (r.status < 200 || r.status >= 300 || !obj || !obj.access_token) {
    const e = new Error(driveErrText("Google 權杖交換失敗", r));
    e.oauthError = obj && obj.error ? String(obj.error) : "";
    throw e;
  }
  return obj;
}
/* loopback 授權：開系統瀏覽器，等 redirect 回 127.0.0.1 */
function oauthLoopback(opts) {
  return new Promise((resolve, reject) => {
    const cfg = driveClientConfig();
    if (!cfg.configured) { reject(new Error(driveNeedsClientMsg())); return; }
    const { verifier, challenge } = pkcePair();
    const state = b64url(crypto.randomBytes(24));
    let settled = false;
    let redirectUri = "";
    const server = http.createServer((req, res) => {
      try {
        const u = new URL(req.url, "http://127.0.0.1");
        if (u.pathname !== "/oauth2callback") {
          res.writeHead(404); res.end(); return;
        }
        const okState = u.searchParams.get("state") === state;
        const code = u.searchParams.get("code") || "";
        const error = u.searchParams.get("error") || "";
        const picked = u.searchParams.get("picked_file_ids") || "";
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end("<meta charset=utf-8><body style='font-family:sans-serif;" +
          "text-align:center;padding-top:60px'><h2>" +
          (code && okState ? "授權完成，請回到大人籌碼" : "授權未完成") +
          "</h2><p>可以關閉這個分頁。</p></body>");
        finish(null, { code, error, picked, okState });
      } catch (e) { finish(e); }
    });
    const timer = setTimeout(() =>
      finish(new Error("Google 登入逾時（5 分鐘未完成），請再試一次")),
      5 * 60 * 1000);
    function finish(err, val) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { server.close(); } catch (e) {}
      if (err) reject(err); else resolve(Object.assign(val, { verifier, redirectUri }));
    }
    server.on("error", e =>
      finish(new Error("無法開啟本機授權接收埠：" + e.message)));
    server.listen(0, "127.0.0.1", () => {
      try {
        redirectUri = "http://127.0.0.1:" +
          server.address().port + "/oauth2callback";
        const url = buildAuthUrl({ clientId: cfg.id, redirectUri, state,
          challenge, prompt: opts.prompt, picker: !!opts.picker,
          loginHint: opts.loginHint });
        shell.openExternal(url).catch(e =>
          finish(new Error("無法開啟系統瀏覽器登入：" + e.message)));
      } catch (e) { finish(e); }

    });
  });
}
async function oauthInteractive(opts) {
  const r = await oauthLoopback(opts);
  if (!r.okState) throw new Error("Google 登入狀態驗證失敗，請再試一次");
  if (r.error === "access_denied" || !r.code)
    throw new Error(opts.picker ? "已取消選擇 Drive 備份檔"
      : "已取消 Google 登入");
  const tok = await tokenRequest({
    grant_type: "authorization_code", code: r.code,
    code_verifier: r.verifier, redirect_uri: r.redirectUri,
  });
  return { tok, picked: r.picked };
}

function tokensFromResponse(tok, prev) {
  return {
    access: tok.access_token,
    refresh: tok.refresh_token || (prev && prev.refresh) || "",
    expiry: Date.now() + Math.max(60, (tok.expires_in | 0) || 3600) * 1000,
    scope: tok.scope || (prev && prev.scope) || "",
  };
}
async function driveFetchAccount(access) {
  const r = await driveHttp("GET",
    "https://openidconnect.googleapis.com/v1/userinfo", access, null, null);
  if (r.status < 200 || r.status >= 300) return "";
  try { return String(JSON.parse(r.body).email || ""); } catch (e) { return ""; }
}
/* 取得可用 access token：有效直接用、refresh 靜默續期、
 * 都沒有才跳瀏覽器選帳號＋同意。forceChoose=切換帳號。 */
async function driveEnsureToken(forceChoose) {
  const cfg = driveClientConfig();
  if (!cfg.configured) throw new Error(driveNeedsClientMsg());
  let tok = driveLoadTokens();
  if (!forceChoose && tok && tok.access &&
      tok.expiry > Date.now() + 60000) return tok;
  if (!forceChoose && tok && tok.refresh) {
    try {
      const r = await tokenRequest({ grant_type: "refresh_token",
        refresh_token: tok.refresh });
      tok = tokensFromResponse(r, tok);
      if (!driveSaveTokens(tok))
        throw new Error("此電腦無法使用系統加密儲存（DPAPI 不可用），" +
          "Drive 權杖未儲存");
      return tok;
    } catch (e) {
      if (e.oauthError === "invalid_grant") driveClearTokens();
      else throw e;
    }
  }
  const { tok: fresh } = await oauthInteractive(
    { prompt: "select_account consent" });
  if (fresh.scope && !fresh.scope.includes("drive.file"))
    throw new Error("Google 授權缺少 drive.file 範圍，" +
      "請重新登入並允許 Drive 存取");
  tok = tokensFromResponse(fresh, forceChoose ? null : tok);
  const email = await driveFetchAccount(tok.access);
  if (!email) throw new Error("Google 未回傳帳號 email，請重新登入");
  if (!driveSaveTokens(tok))
    throw new Error("此電腦無法使用系統加密儲存（DPAPI 不可用），" +
      "Drive 權杖未儲存");
  storeData.drive.account = email;
  saveStoreNow();
  return tok;
}

/* Drive REST（同手機版：資料夾/檔名/保留 10 份） */
function driveFolderQuery() {
  return "name='" + DRIVE_FOLDER_NAME +
    "' and mimeType='application/vnd.google-apps.folder' and trashed=false";
}
async function driveFindFolder(token) {
  const q = encodeURIComponent(driveFolderQuery());
  const r = await driveHttp("GET",
    "https://www.googleapis.com/drive/v3/files?fields=files(id)&q=" + q,
    token, null, null);
  if (r.status < 200 || r.status >= 300) return { id: null, r };
  let files = [];
  try { files = JSON.parse(r.body).files || []; } catch (e) {}
  return { id: files.length ? files[0].id : null, r };
}
async function driveListFiles(token, folderId) {
  const q = encodeURIComponent(
    "'" + folderId + "' in parents and trashed=false");
  const r = await driveHttp("GET",
    "https://www.googleapis.com/drive/v3/files" +
    "?fields=files(id,name,modifiedTime)&orderBy=modifiedTime%20desc" +
    "&pageSize=100&q=" + q, token, null, null);
  if (r.status < 200 || r.status >= 300) return { files: null, r };
  try { return { files: JSON.parse(r.body).files || [], r }; }
  catch (e) { return { files: null, r }; }
}
function drivePruneIds(files) {
  return (files || []).slice(DRIVE_KEEP).map(f => f.id).filter(Boolean);
}
function driveBackupName(d) {
  const p = n => String(n).padStart(2, "0");
  return "da-ren-chou-ma-settings-" + d.getFullYear() + p(d.getMonth() + 1) +
    p(d.getDate()) + "-" + p(d.getHours()) + p(d.getMinutes()) +
    p(d.getSeconds()) + ".json";
}
function driveMultipartBody(boundary, name, folderId, json) {
  const meta = JSON.stringify({ name, parents: [folderId] });
  return Buffer.concat([
    Buffer.from("--" + boundary +
      "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + meta +
      "\r\n--" + boundary + "\r\nContent-Type: application/json\r\n\r\n",
      "utf8"),
    Buffer.from(json, "utf8"),
    Buffer.from("\r\n--" + boundary + "--", "utf8"),
  ]);
}
async function driveDownload(token, fileId) {
  const r = await driveHttp("GET",
    "https://www.googleapis.com/drive/v3/files/" +
    encodeURIComponent(fileId) + "?alt=media", token, null, null);
  if (r.status < 200 || r.status >= 300 || !r.body)
    throw new Error(driveErrText("Drive 下載失敗", r));
  if (r.body.length > 2000000) throw new Error("Drive 備份檔過大，未套用");
  return r.body;
}
async function driveBackupRun(json) {
  if (typeof json !== "string" || !json || json.length > 500000)
    throw new Error("備份內容不正確");
  let tok = await driveEnsureToken(false);
  for (let attempt = 0; attempt < 2; attempt++) {
    let f = await driveFindFolder(tok.access);
    if (!f.id && f.r.status === 401 && attempt === 0) {
      tok = await driveForceRefresh(); continue;
    }
    if (!f.id && f.r.status >= 400)
      throw new Error(driveErrText("Drive 讀取失敗", f.r));
    let folderId = f.id;
    if (!folderId) {
      const meta = Buffer.from(JSON.stringify({ name: DRIVE_FOLDER_NAME,
        mimeType: "application/vnd.google-apps.folder" }), "utf8");
      const cr = await driveHttp("POST",
        "https://www.googleapis.com/drive/v3/files?fields=id", tok.access,
        "application/json; charset=UTF-8", meta);
      if (cr.status === 401 && attempt === 0) {
        tok = await driveForceRefresh(); continue;
      }
      if (cr.status < 200 || cr.status >= 300)
        throw new Error(driveErrText("Drive 資料夾建立失敗", cr));
      folderId = JSON.parse(cr.body).id;
    }
    const boundary = "drcm" + Date.now();
    const body = driveMultipartBody(boundary,
      driveBackupName(new Date()), folderId, json);
    const up = await driveHttp("POST",
      "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart",
      tok.access, "multipart/related; boundary=" + boundary, body);
    if (up.status === 401 && attempt === 0) {
      tok = await driveForceRefresh(); continue;
    }
    if (up.status < 200 || up.status >= 300)
      throw new Error(driveErrText("Drive 上傳失敗", up));
    try { // 保留最近 10 份（同手機版）
      const lf = await driveListFiles(tok.access, folderId);
      for (const id of drivePruneIds(lf.files))
        await driveHttp("DELETE",
          "https://www.googleapis.com/drive/v3/files/" +
          encodeURIComponent(id), tok.access, null, null);
    } catch (e) { /* prune 失敗不影響備份成功 */ }
    storeData.drive.lastBackup = Date.now();
    saveStoreNow();
    return storeData.drive.account;
  }
  throw new Error("Drive 備份失敗：授權已失效，請重新登入");
}
async function driveForceRefresh() {
  const tok = driveLoadTokens();
  if (tok && tok.refresh) {
    try {
      const r = await tokenRequest({ grant_type: "refresh_token",
        refresh_token: tok.refresh });
      const next = tokensFromResponse(r, tok);
      driveSaveTokens(next);
      return next;
    } catch (e) {
      if (e.oauthError === "invalid_grant") driveClearTokens();
      else throw e;
    }
  }
  return driveEnsureToken(false);
}
async function driveRestoreRun() {
  let tok = await driveEnsureToken(false);
  for (let attempt = 0; attempt < 2; attempt++) {
    const f = await driveFindFolder(tok.access);
    if (!f.id && f.r.status === 401 && attempt === 0) {
      tok = await driveForceRefresh(); continue;
    }
    if (!f.id && f.r.status >= 400)
      throw new Error(driveErrText("Drive 讀取失敗", f.r));
    let fileId = "";
    if (f.id) {
      const lf = await driveListFiles(tok.access, f.id);
      if (!lf.files && lf.r.status === 401 && attempt === 0) {
        tok = await driveForceRefresh(); continue;
      }
      if (lf.files && lf.files.length) fileId = lf.files[0].id;
    }
    if (!fileId) {
      // drive.file 綁 client：手機建的備份可能看不到。
      // 先找本 client 已被授權/建立過的備份檔，仍無則開 Picker。
      const q = encodeURIComponent(
        "name contains 'da-ren-chou-ma-settings-' and trashed=false");
      const sr = await driveHttp("GET",
        "https://www.googleapis.com/drive/v3/files" +
        "?fields=files(id,name,modifiedTime)&orderBy=modifiedTime%20desc" +
        "&pageSize=10&q=" + q, tok.access, null, null);
      if (sr.status >= 200 && sr.status < 300) {
        try {
          const files = JSON.parse(sr.body).files || [];
          if (files.length) fileId = files[0].id;
        } catch (e) {}
      }
    }
    if (fileId) {
      const body = await driveDownload(tok.access, fileId);
      storeData.drive.lastRestore = Date.now();
      saveStoreNow();
      return { body, source: storeData.drive.account };
    }
    break;
  }
  // Picker：使用者親自選備份檔（例如手機版建立的）授權本 client 讀取
  const { tok: pickerTok, picked } = await oauthInteractive({ picker: true });
  const ids = String(picked || "").split(",").filter(Boolean);
  if (!ids.length)
    throw new Error("Drive 尚無桌面版可見的大人籌碼備份，請先備份，" +
      "或在選檔畫面選擇手機版備份檔");
  const body = await driveDownload(pickerTok.access_token, ids[0]);
  storeData.drive.lastRestore = Date.now();
  saveStoreNow();
  return { body, source: storeData.drive.account || "Google Drive 選檔" };
}
async function driveAction(action, json) {
  if (driveBusy) { driveCb("error", "Google Drive 操作進行中，請稍候"); return; }
  driveBusy = true;
  try {
    if (action === "backup") {
      const acct = await driveBackupRun(json);
      driveCb("backup_ok", acct || "Google 帳號");
    } else if (action === "restore") {
      httpBodies.delete("drive_restore"); // 失敗不誤用舊還原內容
      const { body, source } = await driveRestoreRun();
      putHttpBody("drive_restore", body);
      driveCb("restore_ok", source, body.length);
    } else if (action === "switch") {
      await driveEnsureToken(true);
      driveCb("switched", storeData.drive.account);
    } else if (action === "signout") {
      const tok = driveLoadTokens();
      const revokeTok = tok && (tok.refresh || tok.access);
      driveClearTokens();
      if (revokeTok) {
        try {
          await driveHttp("POST", "https://oauth2.googleapis.com/revoke",
            null, "application/x-www-form-urlencoded",
            Buffer.from(new URLSearchParams({ token: revokeTok }).toString(),
              "utf8"));
        } catch (e) { /* 本機已清，撤銷失敗不擋登出 */ }
      }
      driveCb("signed_out", "");
    }
  } catch (e) {
    driveCb("error", String(e && e.message || e));
  } finally { driveBusy = false; }
}
function driveStatusJson() {
  const cfg = driveClientConfig();
  return JSON.stringify({
    account: storeData.drive.account || "",
    lastBackup: storeData.drive.lastBackup || 0,
    lastRestore: storeData.drive.lastRestore || 0,
    desktop: true,
    needsClientId: !cfg.configured,
    configPath: cfg.configured ? "" : driveConfigPath(),
  });
}
async function fileBackup(json) {
  if (typeof json !== "string" || !json || json.length > 500000) {
    driveCb("error", "備份內容不正確"); return;
  }
  try {
    const r = await dialog.showSaveDialog(mainWin, {
      title: "儲存大人籌碼設定備份",
      defaultPath: "da-ren-chou-ma-settings.json",
      filters: [{ name: "JSON", extensions: ["json"] }],
    });
    if (r.canceled || !r.filePath) { driveCb("error", "已取消存檔"); return; }
    fs.writeFileSync(r.filePath, json, "utf8");
    driveCb("file_backup_ok", "");
  } catch (e) {
    driveCb("error", "存檔失敗：" + String(e && e.message || e));
  }
}
async function fileRestore() {
  try {
    const r = await dialog.showOpenDialog(mainWin, {
      title: "選擇大人籌碼設定備份",
      properties: ["openFile"],
      filters: [{ name: "JSON", extensions: ["json"] }],
    });
    if (r.canceled || !r.filePaths.length) {
      driveCb("error", "已取消選檔"); return;
    }
    const text = fs.readFileSync(r.filePaths[0], "utf8");
    if (text.length > 500000) throw new Error("檔案過大");
    putHttpBody("drive_restore", text);
    driveCb("file_restore_ok", "", text.length);
  } catch (e) {
    httpBodies.delete("drive_restore"); // 讀檔失敗清舊還原內容，不誤用
    driveCb("error", "讀檔失敗：" + String(e && e.message || e));
  }
}

/* ---------- IPC：同步橋（store/secret/版本）＋非同步動作 ---------- */
function registerIpc() {
  ipcMain.on("native:sync", (ev, method, args) => {
    const a = Array.isArray(args) ? args : [];
    try {
      switch (method) {
        case "storeGet":
          ev.returnValue = isValidStoreKey(a[0]) &&
            typeof storeData.js[a[0]] === "string" ? storeData.js[a[0]] : "";
          return;
        case "storeSet":
          if (isValidStoreKey(a[0]) &&
              !(typeof a[1] === "string" && a[1].length > 5000000)) {
            if (a[1]) storeData.js[a[0]] = String(a[1]);
            else delete storeData.js[a[0]];
            saveStoreSoon();
          }
          ev.returnValue = null; return;
        case "storeKeys":
          ev.returnValue = JSON.stringify(
            Object.keys(storeData.js).filter(isValidStoreKey));
          return;
        case "secretSet": ev.returnValue = secretSet("fugle", a[0]); return;
        case "secretGet": ev.returnValue = secretGet("fugle"); return;
        case "secretSetNamed":
          ev.returnValue = /^[A-Za-z0-9_]{1,64}$/.test(String(a[0] || ""))
            ? secretSet(String(a[0]), a[1]) : "bad secret";
          return;
        case "secretGetNamed":
          ev.returnValue = /^[A-Za-z0-9_]{1,64}$/.test(String(a[0] || ""))
            ? secretGet(String(a[0])) : "";
          return;
        case "httpChunk": {
          const e = httpBodies.get(String(a[0] || ""));
          const off = a[1] | 0, len = a[2] | 0;
          ev.returnValue = !e || off < 0 || len <= 0 || off >= e.body.length
            ? "" : e.body.substring(off, Math.min(e.body.length, Math.max(off, off + len)));
          return;
        }
        case "appVersion":
          ev.returnValue = DESKTOP_VERSION_CODE + "|" + DESKTOP_VERSION_NAME;
          return;
        case "hotAssetInfo":
          ev.returnValue = (storeData.hot.version || 0) + "|" +
            (storeData.hot.prev || 0);
          return;
        case "verifyUpdateMeta":
          ev.returnValue =
            verifyApkSig(a[0], normSha(a[1]), a[2]) &&
            (!a[3] || verifyAssetSig(a[3], normSha(a[4]), a[5]));
          return;
        case "verifyUpdateMeta2":
          ev.returnValue = verifyMetaSig(a[0], a[1], a[2], a[3], a[4],
            a[5], a[6], normSha(a[7]), normSha(a[8]), a[9]);
          return;
        case "shellVersion":
          ev.returnValue = SHELL_VERSION;
          return;
        case "verifyWindowsUpdate":
          ev.returnValue = verifyWindowsSig(a[0], a[1], normSha(a[2]),
            a[3], a[4]);
          return;
        case "driveStatus":
          ev.returnValue = driveStatusJson();
          return;
        case "openUrl":
          if (!isHttpsUrl(a[0])) { ev.returnValue = "bad url"; return; }
          shell.openExternal(String(a[0])).catch(() => {});
          ev.returnValue = "ok"; return;
        case "openYouTubePip":
          if (!isYouTubeUrl(a[0])) { ev.returnValue = "bad url"; return; }
          shell.openExternal(String(a[0])).catch(() => {});
          ev.returnValue = "browser"; return;
        case "pipPermissionStatus": ev.returnValue = "unsupported"; return;
        case "canDrawOverlays": ev.returnValue = false; return; // v210 與 Android 一致
        case "enterPip": ev.returnValue = "unsupported"; return;
        case "downloadedApkInfo": ev.returnValue = 0; return;
        default: ev.returnValue = null; return;
      }
    } catch (e) { ev.returnValue = null; }
  });
  ipcMain.on("native:async", (ev, method, args) => {
    const a = Array.isArray(args) ? args : [];
    try {
      switch (method) {
        case "httpGet": doHttp(String(a[0]), String(a[1]), a[2], null, null); break;
        case "httpPost":
          doHttp(String(a[0]), String(a[1]), a[2],
            a[3] == null ? "" : String(a[3]), a[4] || null);
          break;
        case "httpDone": httpBodies.delete(String(a[0] || "")); break;
        case "openTaifexVerify": openTaifexVerify(a[0], a[1]); break;
        case "fileBackup": fileBackup(a[0]); break;
        case "fileRestore": fileRestore(); break;
        case "driveBackup": driveAction("backup", a[0]); break;
        case "driveRestore": driveAction("restore"); break;
        case "driveSwitchAccount": driveAction("switch"); break;
        case "driveSignOut": driveAction("signout"); break;
        case "applyHotAssetSigned":
          applyHotAssetSigned(String(a[0]), a[1] | 0, a[2], a[3]); break;
        case "restoreBuiltinAsset": {
          try {
            const curVer = storeData.hot.version || 0;
            if (fs.existsSync(hotFile())) {
              fs.renameSync(hotFile(), hotPrevFile());
              storeData.hot.prev = curVer;
            }
            storeData.hot.version = 0;
            storeData.hot.bootPending = false;
            storeData.hot.bootFails = 0;
            saveStoreNow();
            hotCb("restored", "已還原內建介面");
          } catch (e) { hotCb("error", "還原失敗：" + String(e && e.message || e)); }
          break;
        }
        case "reloadApp": loadApp(); break;
        case "hotAssetOk": {
          const applied = storeData.hot.version || 0;
          if (applied > 0 && (a[0] | 0) !== applied) break;
          loadingHotAsset = false;
          if (hotWatchdog) { clearTimeout(hotWatchdog); hotWatchdog = null; }
          storeData.hot.bootPending = false;
          storeData.hot.bootFails = 0;
          saveStoreSoon();
          break;
        }
        case "hotAssetFail":
          if (loadingHotAsset) { disableHotAsset(false); loadBuiltin(); }
          break;
        case "setThemeColors": {
          const bg = /^#[0-9a-fA-F]{6}$/.test(String(a[0] || ""))
            ? String(a[0]) : null;
          if (bg && mainWin && !mainWin.isDestroyed())
            mainWin.setBackgroundColor(bg);
          break;
        }
        case "toast": break; // preload 端自繪 toast，不進主程序
        case "openPipSettings": case "requestOverlayPermission":
        case "openOverlaySettings": case "openInstallSettings":
          break; // Android 專屬設定頁，桌面版無此概念（狀態已明示不支援）
        case "installDownloaded": case "downloadAndInstallSigned":
        case "downloadApkOnlySigned":
          evalJs("window.__updateCb && window.__updateCb(" +
            JSON.stringify("error") + ",-1," +
            JSON.stringify("桌面版不下載安裝套件，介面更新走熱更新") + ")");
          break;
        default: break;
      }
    } catch (e) { /* bridge must never crash the shell */ }
  });
}

/* ---------- 視窗 ---------- */
function restoredBounds() {
  // v2 記憶上次視窗大小/位置/最大化；螢幕組態變了（拔外接螢幕）就退回預設
  const w = storeData.win;
  const dflt = { width: 1280, height: 860 };
  if (!w || ![w.x, w.y, w.width, w.height].every(Number.isFinite)) return dflt;
  if (w.width < 680 || w.height < 520 || w.width > 8000 || w.height > 8000)
    return dflt;
  try {
    const visible = screen.getAllDisplays().some(d => {
      const a = d.workArea;
      return w.x < a.x + a.width - 80 && w.x + w.width > a.x + 80 &&
        w.y < a.y + a.height - 40 && w.y + 40 > a.y;
    });
    if (!visible) return dflt;
  } catch (e) { return dflt; }
  return { x: w.x, y: w.y, width: w.width, height: w.height };
}
function createWindow() {
  const bounds = restoredBounds();
  mainWin = new BrowserWindow({
    ...bounds, minWidth: 680, minHeight: 520,
    title: "大人籌碼",
    icon: path.join(__dirname, "icon.png"),
    backgroundColor: "#0e1116",
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  const wc = mainWin.webContents;
  wc.setUserAgent(UA);
  // 外部連結一律開系統瀏覽器，主視窗只載本機介面檔
  wc.setWindowOpenHandler(({ url }) => {
    if (isHttpsUrl(url)) shell.openExternal(url).catch(() => {});
    return { action: "deny" };
  });
  wc.on("will-navigate", (ev, url) => {
    if (!url.startsWith("file://")) {
      ev.preventDefault();
      if (isHttpsUrl(url)) shell.openExternal(url).catch(() => {});
    }
  });
  // 回前景喚醒檢查更新（對照 Android onResume __appWake）
  mainWin.on("focus", () => evalJs("window.__appWake && window.__appWake()"));
  if (storeData.win && storeData.win.maximized) mainWin.maximize();
  let boundsTimer = null;
  const rememberBounds = () => {
    if (!mainWin || mainWin.isDestroyed()) return;
    const b = mainWin.getNormalBounds();
    storeData.win = { x: b.x, y: b.y, width: b.width, height: b.height,
      maximized: mainWin.isMaximized() };
    saveStoreSoon();
  };
  const rememberSoon = () => {
    if (boundsTimer) clearTimeout(boundsTimer);
    boundsTimer = setTimeout(rememberBounds, 400);
  };
  mainWin.on("resize", rememberSoon);
  mainWin.on("move", rememberSoon);
  mainWin.on("maximize", rememberSoon);
  mainWin.on("unmaximize", rememberSoon);
  mainWin.on("close", rememberBounds);
  mainWin.on("closed", () => { mainWin = null; });
  loadApp();
}

const gotLock = app ? app.requestSingleInstanceLock() : false;
if (!app) {
  // Node probe 環境：只匯出純函數供驗證，不啟動視窗
  module.exports = { isAllowedHttpUrl, isAllowedUpdateUrl, isHttpsUrl,
    isYouTubeUrl, isValidStoreKey, verifyAssetSig, verifyApkSig,
    verifyMetaSig, verifyWindowsSig, validAssetText, normSha, pkcePair, buildAuthUrl,
    isAllowedDriveUrl, driveFolderQuery, drivePruneIds, driveBackupName,
    driveMultipartBody, tokensFromResponse, DRIVE_SCOPES, DRIVE_KEEP,
    BUILTIN_ASSET_VERSION, DESKTOP_VERSION_CODE, SHELL_VERSION };
} else
if (!gotLock) {
  app.quit();
} else {
  app.on("second-instance", () => {
    if (mainWin) {
      if (mainWin.isMinimized()) mainWin.restore();
      mainWin.focus();
    }
  });
  app.whenReady().then(() => {
    loadStore();
    registerIpc();
    Menu.setApplicationMenu(null);
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });
  app.on("before-quit", () => {
    if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
    saveStoreNow();
  });
  app.on("window-all-closed", () => { app.quit(); });
}
