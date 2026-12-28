"use strict";
/* 大人籌碼 Windows 版橋接（preload，contextIsolation）
 * 把 Android 版 window.Native 介面映射到主程序 IPC：
 * 同步方法（store/secret/版本/驗章）走 sendSync，
 * 非同步動作（HTTP/檔案/熱更新）走 send，結果由主程序
 * 以 window.__httpCb/__driveCb/__hotCb/__taifexVerifyCb 回呼，
 * 與手機版完全相同，index.html 不需改一行。
 * 刻意不提供：encryptKeysForBackup/decryptKeysFromBackup
 * （介面自動退 WebCrypto 同格式）、無簽章舊橋
 * applyHotAsset/downloadAndInstall（桌面版只走簽章路徑）。
 */
const { contextBridge, ipcRenderer } = require("electron");

const sync = method => (...args) =>
  ipcRenderer.sendSync("native:sync", method, args);
const async_ = method => (...args) =>
  ipcRenderer.send("native:async", method, args);

let toastTimer = null;
function toast(msg) {
  try {
    const text = String(msg || "").slice(0, 200);
    if (!text) return;
    let el = document.getElementById("__desktopToast");
    if (!el) {
      el = document.createElement("div");
      el.id = "__desktopToast";
      el.style.cssText = "position:fixed;left:50%;bottom:96px;" +
        "transform:translateX(-50%);z-index:99999;max-width:86vw;" +
        "background:rgba(20,24,32,.94);color:#fff;padding:10px 16px;" +
        "border-radius:10px;font-size:14px;line-height:1.5;" +
        "box-shadow:0 6px 24px rgba(0,0,0,.35);pointer-events:none;" +
        "opacity:0;transition:opacity .25s;text-align:center";
      (document.body || document.documentElement).appendChild(el);
    }
    el.textContent = text;
    el.style.opacity = "1";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.style.opacity = "0"; }, 3200);
  } catch (e) {}
}

contextBridge.exposeInMainWorld("Native", {
  // HTTP（主程序抓取，白名單同手機版）
  httpGet: async_("httpGet"),
  httpPost: async_("httpPost"),
  httpChunk: sync("httpChunk"),
  httpDone: async_("httpDone"),
  // 設定儲存（本機 store.json，鍵名規則同手機版）
  storeGet: sync("storeGet"),
  storeSet: sync("storeSet"),
  storeKeys: sync("storeKeys"),
  // API Key（safeStorage/DPAPI 加密，不明文落盤）
  secretSet: sync("secretSet"),
  secretGet: sync("secretGet"),
  secretSetNamed: sync("secretSetNamed"),
  secretGetNamed: sync("secretGetNamed"),
  // 外部連結 / YouTube（開系統瀏覽器）
  openUrl: sync("openUrl"),
  openYouTubePip: sync("openYouTubePip"),
  // 期交所驗證窗（隔離視窗，無橋接）
  openTaifexVerify: async_("openTaifexVerify"),
  // 備份：檔案存檔/選檔可用；Drive 登入桌面版 v1 不支援（明示）
  fileBackup: async_("fileBackup"),
  fileRestore: async_("fileRestore"),
  driveStatus: sync("driveStatus"),
  driveBackup: async_("driveBackup"),
  driveRestore: async_("driveRestore"),
  driveSwitchAccount: async_("driveSwitchAccount"),
  driveSignOut: async_("driveSignOut"),
  // 更新：只套介面熱更新（簽章+SHA 驗證），不下載 APK
  appVersion: sync("appVersion"),
  hotAssetInfo: sync("hotAssetInfo"),
  hotAssetOk: async_("hotAssetOk"),
  hotAssetFail: async_("hotAssetFail"),
  verifyUpdateMeta: sync("verifyUpdateMeta"),
  verifyUpdateMeta2: sync("verifyUpdateMeta2"),
  shellVersion: sync("shellVersion"),
  verifyWindowsUpdate: sync("verifyWindowsUpdate"),
  applyHotAssetSigned: async_("applyHotAssetSigned"),
  restoreBuiltinAsset: async_("restoreBuiltinAsset"),
  reloadApp: async_("reloadApp"),
  downloadedApkInfo: sync("downloadedApkInfo"),
  downloadAndInstallSigned: async_("downloadAndInstallSigned"),
  downloadApkOnlySigned: async_("downloadApkOnlySigned"),
  installDownloaded: async_("installDownloaded"),
  openInstallSettings: async_("openInstallSettings"),
  // Android 專屬（桌面版狀態明示不支援，設定頁不會假裝可用）
  pipPermissionStatus: sync("pipPermissionStatus"),
  canDrawOverlays: sync("canDrawOverlays"),
  enterPip: sync("enterPip"),
  openPipSettings: async_("openPipSettings"),
  requestOverlayPermission: async_("requestOverlayPermission"),
  openOverlaySettings: async_("openOverlaySettings"),
  // 其他
  toast,
  setThemeColors: async_("setThemeColors"),
});
