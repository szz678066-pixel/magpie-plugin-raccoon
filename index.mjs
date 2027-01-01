import { fileURLToPath as __fileUrlToPath } from "node:url";
const __bundledScriptsDir = (() => { try { return __fileUrlToPath(new URL("./scripts/", import.meta.url)).split(String.fromCharCode(92)).join("/") } catch { return "" } })() /* raccoon github self-contained release (magpie-plugin-raccoon) */
/* raccoon antirisk v3.4.4 final seal (local patch) */
// raccoon model switch adaptive sync v1 (local patch)
// raccoon audit p1-p5 + thinking cache persist v1 (local patch)
// raccoon sticky auto ip allocator v1 (local patch)
// raccoon bounded retry + local trace v1 (local patch)
// raccoon local token budget nonblocking v1 (local patch)
// raccoon audit hardening v2 (local patch)
/* raccoon antirisk v3.4.5 round2 seal (local patch) */
import * as __fsNsV39 from "node:fs";
// OpenCode & Magpie provider plugin for SenseTime Raccoon (商汤小浣熊, xiaohuanxiong.com).
//
// Raccoon signs in through xiaohuanxiong.com's desktop authorization page
// (/code/authorize -> office-raccoon://auth/callback?code=...&state=...), or
// reads the live session Raccoon's desktop app keeps in its auth.json
// (read-only; desktopAuthCandidates lists where). Chats are OpenAI-compatible
// chat completions at /api/web/llm/v2/chat/completions.

import { createHash, createCipheriv, randomUUID, randomBytes } from "node:crypto"
import { createServer } from "node:http"
import { mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { homedir, release } from "node:os"
import { dirname, join } from "node:path"

const PROVIDER_ID = "raccoon"
// Exact short ids measured with magpie#7668's double-reasoning 400:
// the raccoon flash and flash-lite ids plus the issue's own -p spelling.
const FLASH68_RACCOON_IDS = new Set([
  "sn-sensenova-6-8-flash-lite", "sn-sensenova-6-8-flash", "sn-sensenova-6-8-flash-p",
])
const PROVIDER_NAME = "商汤小浣熊"
const NPM = "@ai-sdk/openai-compatible"

// www, not the bare domain: on some networks Volcengine's WAF in front of
// both turns away every request whose Host is the bare xiaohuanxiong.com
// (403, empty body) while www, the same service at the same address, is
// served (plugins#2429). RACCOON_MAIN_SITE_URL still overrides it.

/* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
import * as __fs347 from "node:fs"
import * as __os347 from "node:os"
import * as __cp347 from "node:child_process"
import { AsyncLocalStorage as __ALS347 } from "node:async_hooks"
import { createHash as __sha347, randomBytes as __rand347, randomUUID as __uuid347 } from "node:crypto"

const __v347LockAls = new __ALS347()
const __v347HeldSet = (store) => new Set(store || [])
function __v347PidAlive(pid) { try { process.kill(pid, 0); return true } catch (e) { return e?.code === "EPERM" } }
function __v347Sleep(ms) { return new Promise(r => setTimeout(r, ms)) }
function __v347HostId() {
  let ns = ""
  try { ns = __fs347.readlinkSync("/proc/self/ns/pid") } catch {}
  return (__os347.hostname() + " " + ns).trim()
}
// Bun 1.4.2 treats proxy:"" (and null/undefined/false) as falling back to HTTP_PROXY/HTTPS_PROXY env.
// Setting NO_PROXY="*" ONLY around the synchronous fetch() call forces direct without affecting any concurrent explicit-proxy fetch.
const __v348BypassSym = Symbol("raccoon-bridge-bypass-v348") /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
const __v349PreParsedSym = Symbol("raccoon-nostream-preparsed") /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
function __v347FetchDirect(url, init = {}) {
  const prev = process.env.NO_PROXY
  process.env.NO_PROXY = "*"
  try { return fetch(url, { ...init, [__v348BypassSym]: true, ...(process.versions.bun ? { proxy: "" } : {}) }) } /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
  finally { if (prev === undefined) delete process.env.NO_PROXY; else process.env.NO_PROXY = prev }
}
// Explicit proxy URL with NO_PROXY="" around the synchronous fetch() call so ambient NO_PROXY never bypasses the bound proxy.
function __v347FetchProxied(url, proxyUrl, init = {}) {
  if (proxyUrl === undefined || proxyUrl === null || proxyUrl === "" || proxyUrl === "__DIRECT__") return __v347FetchDirect(url, init)
  if (!process.versions.bun) return fetch(url, { ...init, [__v348BypassSym]: true })
  const prev = process.env.NO_PROXY
  process.env.NO_PROXY = ""
  try { return fetch(url, { ...init, [__v348BypassSym]: true, proxy: String(proxyUrl) }) } /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
  finally { if (prev === undefined) delete process.env.NO_PROXY; else process.env.NO_PROXY = prev }
}
function __v347FetchAuto(url, proxyUrl, init = {}) {
  if (__raccoonAllDirectV5()) return __v347FetchDirect(url, init)
  return __v347FetchProxied(url, proxyUrl, init)
}
// Host-compatible renew lock (host.js lockRenew): .renew-<sha256(slotKey)16>.lock, wx create, 60s stale, pid+host alive check.
// Reentrant via AsyncLocalStorage on the lock path, so nested acquisition in same async flow NEVER self-deadlocks.
async function __v347AcquireRenewFile(fp, slotKey) {
  const lockPath = `${fp}.renew-${__sha347("sha256").update(String(slotKey || "raccoon")).digest("hex").slice(0, 16)}.lock`
  const held = __v347LockAls.getStore()
  if (held && held.has(lockPath)) return async (fn) => fn()
  return async (fn) => {
    const me = JSON.stringify({ pid: process.pid, host: __v347HostId(), at: Date.now(), n: __uuid347() })
    const start = Date.now()
    let releaseFile = null
    for (let wait = 10; ; wait = Math.min(wait * 2, 500)) {
      try {
        __fs347.writeFileSync(lockPath, me, { flag: "wx", mode: 0o600 })
        releaseFile = () => { try { if (__fs347.readFileSync(lockPath, "utf8") === me) __fs347.unlinkSync(lockPath) } catch {} }
        break
      } catch (e) {
        if (!["EEXIST", "EPERM", "EACCES"].includes(e?.code)) throw e
      }
      let raw = null, h = null, age = 0
      try { raw = __fs347.readFileSync(lockPath, "utf8"); age = Date.now() - __fs347.statSync(lockPath).mtimeMs; h = JSON.parse(raw) } catch {}
      const here = h?.host === undefined || h.host === __v347HostId()
      const stale = Number.isInteger(h?.pid) ? (here && !__v347PidAlive(h.pid)) || Date.now() - Number(h.at || 0) > 60000 : age > 60000
      if (raw !== null && stale) {
        try { if (__fs347.readFileSync(lockPath, "utf8") === raw) __fs347.unlinkSync(lockPath) } catch {}
        continue
      }
      if (Date.now() - start > 45000) {
        const eT = new Error("renew lock busy for slot " + slotKey)
        eT.status = 503
        throw eT
      }
      await __v347Sleep(wait)
    }
    const nextSet = new Set(held || [])
    nextSet.add(lockPath)
    try { return await __v347LockAls.run(nextSet, () => fn()) }
    finally { try { releaseFile && releaseFile() } catch {} }
  }
}
// Unified renewal mutex across ALL paths: uses host client.auth.lock when present (host ALS reentrant, counts as pending renewal),
// otherwise uses host-compatible lock file. Inner fn() runs under both cross-process lock AND caller's single-flight.
async function __v347RunUnderRenewLock(client, slotKey, fn, alreadyHostHeld = false) {
  const id = String(slotKey || "raccoon")
  // Host's own auth.refresh already holds this account's renewal lock (host.js: "from magpie's own renewal (auth.refresh, which holds the lock already), it runs fn at once").
  // Never re-lock when invoked from host refresh: prevents cross-process RPC lock self-deadlock.
  if (alreadyHostHeld) return await fn()
  if (client && client.auth && typeof client.auth.lock === "function") {
    return await client.auth.lock({ path: { id } }, () => fn())
  }
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const runWithFile = await __v347AcquireRenewFile(cfgDir + "/plugin-auth.json", id)
  return await runWithFile(fn)
}
// Host plugin-auth.json.lock (store.go lockAuth): wx empty file, 10s stale by mtime, held ONLY for synchronous/fast read-modify-rename (no network).
async function __v347UpdateAuthSlots(fp, mutator) {
  const lock = fp + ".lock"
  const start = Date.now()
  let acquired = false, __myInoV348 = null /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
  for (let wait = 5; ; wait = Math.min(wait * 2, 50)) {
    try {
      const fd = __fs347.openSync(lock, "wx", 0o600)
      try { __myInoV348 = Number(__fs347.fstatSync(fd).ino) } catch {}
      try { __fs347.closeSync(fd) } catch {}
      acquired = true
      break
    } catch (e) {
      if (!["EEXIST", "EPERM", "EACCES"].includes(e?.code)) throw e
    }
    let __staleInoV348 = null
    try {
      const __stLs = __fs347.statSync(lock)
      if (Date.now() - __stLs.mtimeMs > 10000) __staleInoV348 = Number(__stLs.ino)
    } catch {}
    if (__staleInoV348 !== null) {
      try {
        const __nowLs = __fs347.statSync(lock)
        if (Number(__nowLs.ino) === __staleInoV348 && Date.now() - __nowLs.mtimeMs > 10000) __fs347.unlinkSync(lock)
      } catch {}
      continue
    }
    if (Date.now() - start > 20000) throw new Error("plugin-auth.json.lock acquire timeout")
    await __v347Sleep(wait)
  }
  try {
    let cur
    try { cur = JSON.parse(__fs347.readFileSync(fp, "utf8")) } catch (eR) { throw new Error("plugin-auth.json unreadable, refusing write: " + (eR?.message || eR)) }
    if (!cur || typeof cur !== "object" || Array.isArray(cur)) throw new Error("plugin-auth.json shape invalid, refusing write")
    const next = mutator(JSON.parse(JSON.stringify(cur)))
    if (next === null || next === undefined) return false
    const tmp = fp + "." + process.pid + "." + __rand347(4).toString("hex") + ".tmp"
    __fs347.writeFileSync(tmp, JSON.stringify(next, null, 2), "utf8")
    try { const fd = __fs347.openSync(tmp, "r+"); try { __fs347.fsyncSync(fd) } catch {} finally { try { __fs347.closeSync(fd) } catch {} } } catch {}
    for (let r = 0; ; r++) {
      try { __fs347.renameSync(tmp, fp); break } catch (eR) {
        if (r >= 5) { try { __fs347.unlinkSync(tmp) } catch {}; throw eR }
        await __v347Sleep(60 * (r + 1))
      }
    }
    return true
  } finally {
    if (acquired) { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
      try { if (__myInoV348 === null || Number(__fs347.statSync(lock).ino) === __myInoV348) __fs347.unlinkSync(lock) } catch {}
    }
  }
}
function __v347BizCode(payload) {
  if (!payload || typeof payload !== "object") return ""
  const c = payload.code !== undefined ? payload.code : payload?.error?.code
  return c === undefined || c === null ? "" : String(c)
}
function __v347IsRefreshExpired(status, payload) {
  const bc = __v347BizCode(payload)
  return status === 401 || bc === "200003" || bc === "200001" || bc === "200002"
}
function __v347IsIamToken(tok) {
  try { const cl = decodeJwtClaims(tok) || {}; return /\/iam$/.test(String(cl.iss || "")) } catch { return false }
}
const __v347IamInflight = new Map()
async function __v347EnsureIamConfirm(tok, proxyUrl) {
  if (!tok || !__v347IsIamToken(tok)) return false
  const k = String(tok).slice(-48)
  if (__v347IamInflight.has(k)) return __v347IamInflight.get(k)
  const p = (async () => {
    try {
      const r = await __v347FetchAuto(`${mainOrigin()}/api/web/auth/v1/iam/confirm`, proxyUrl === undefined || proxyUrl === "" ? "" : proxyUrl, { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer " + String(tok).replace(/^Bearer\s+/i, "") },
        body: "{}",
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        signal: AbortSignal.timeout(15000),
      })
      if (r.status === 401) return false
      const j = await r.json().catch(() => null)
      return !!(r.ok && j && Number(j.code) === 0)
    } catch { return false }
    finally { __v347IamInflight.delete(k) }
  })()
  __v347IamInflight.set(k, p)
  return p
}

const SITE = "https://www.xiaohuanxiong.com"
const mainOrigin = () => (process.env.RACCOON_MAIN_SITE_URL || SITE).replace(/\/+$/, "")
const authBase = () => (process.env.RACCOON_AUTH_API_BASE || `${mainOrigin()}/api/web/auth/v1`).replace(/\/+$/, "")
const llmBase = () => (process.env.RACCOON_LLM_BASE_URL || `${mainOrigin()}/api/web/llm/v2`).replace(/\/+$/, "")

const EARLY_MS = 60 * 1000
const LEAD_MS = 5 * 60 * 1000
const KEEP_RENEWED_MS = 60 * 1000
const CATALOG_TTL_MS = 10 * 60 * 1000

const desktopPlatform = (plat = process.platform) => (plat === "darwin" ? "desktop-mac" : "desktop-windows")
const desktopHeaders = () => ({
  "x-client-platform": clientPlatform(),
  "x-client-version": "v" + CLIENT_APP_VERSION, // raccoon antirisk v3.2.1 header merge seal + bills/catalog guard (local patch)
})

// ---- the desktop client's chat requests ---------------------------------------
//
// Raccoon's desktop client (1.3.0) sends its chats from its bundled agent
// (box-agent 1.0.7, Python 3.12.13 with openai-python 2.8.0's AsyncOpenAI):
// the SDK's own headers, and the host client's identity (box_agent.client_info
// headers_for_url, given by the app's buildBoxAgentClientInfo: its package
// name, desktop-<os>-<arch>, v<app version>, the system's version, channel
// "official"). A chat sent with an agent's User-Agent, or magpie's, names
// neither, while Raccoon's 200109 restriction ("非官方客户端访问", plugins#1839,
// plugins#2290) is about which client a request comes from. So a chat goes
// with these, and nothing else the host or the agent put on it.
const CLIENT_APP_VERSION = "1.3.7" // raccoon antirisk 200109 root fix v2 (local patch)
const CLIENT_PACKAGE = "@raccoon/office-desktop"
const OPENAI_PYTHON = "2.8.0"
const CPYTHON = "3.12.13"
// box_agent.config LLMConfig.timeout, which the SDK names in every request
const READ_TIMEOUT_S = "1200.0"

// clientPlatform is buildBoxAgentClientInfo's normalizeDesktopPlatform.
const clientPlatform = (plat = process.platform, arch = process.arch) => {
  const os = plat === "darwin" ? "macos" : plat === "win32" ? "windows" : plat === "linux" ? "linux" : "unknown"
  const a = arch === "ia32" ? "x86" : ["x64", "arm", "arm64"].includes(arch) ? arch : "unknown"
  return `desktop-${os}-${a}`
}

// systemVersion is Electron's process.getSystemVersion(): macOS's product
// version as major.minor.patch (not the Darwin kernel's, which os.release()
// gives), and the kernel's release elsewhere (10.0.26100 on Windows).
let systemVersionRead
function systemVersion(plat = process.platform) {
  if (plat !== "darwin") return release().trim()
  if (systemVersionRead === undefined) {
    systemVersionRead = ""
    try {
      const plist = readFileSync("/System/Library/CoreServices/SystemVersion.plist", "utf8")
      const v = /<key>ProductVersion<\/key>\s*<string>([0-9.]+)<\/string>/.exec(plist)?.[1] ?? ""
      const parts = v.split(".").filter(Boolean)
      if (parts.length) systemVersionRead = [...parts, "0", "0"].slice(0, 3).join(".")
    } catch {}
  }
  return systemVersionRead
}

// stainlessOS and stainlessArch are openai-python's platform names.
const stainlessOS = (plat = process.platform) =>
  plat === "darwin" ? "MacOS" : plat === "win32" ? "Windows" : plat === "linux" ? "Linux" : `Other:${plat}`
const stainlessArch = (arch = process.arch) =>
  arch === "arm64" ? "arm64" : arch === "x64" ? "x64" : arch === "ia32" ? "x32" : arch === "arm" ? "arm" : `other:${arch}`

// clientChatHeaders are the headers the desktop client's chat request goes
// with, before its sign-in and its conversation's.
function clientChatHeaders(plat = process.platform, arch = process.arch) {
  const h = {
    Accept: "application/json",
    "Content-Type": "application/json",
    "User-Agent": `AsyncOpenAI/Python ${OPENAI_PYTHON}`,
    "X-Stainless-Lang": "python",
    "X-Stainless-Package-Version": OPENAI_PYTHON,
    "X-Stainless-OS": stainlessOS(plat),
    "X-Stainless-Arch": stainlessArch(arch),
    "X-Stainless-Runtime": "CPython",
    "X-Stainless-Runtime-Version": CPYTHON,
    "X-Stainless-Async": "async:asyncio",
    "x-stainless-retry-count": "0",
    "x-stainless-read-timeout": READ_TIMEOUT_S,
    "x-client-name": CLIENT_PACKAGE,
    "x-client-platform": clientPlatform(plat, arch),
    "x-client-version": `v${CLIENT_APP_VERSION}`,
    "x-client-channel": "official",
  }
  const os = systemVersion(plat)
  if (os) h["x-client-os-version"] = os
  return h
}

// raccoon antirisk v3.2 protocol parity + control-plane seal (local patch)
// Single authoritative non-chat header builder: matches official desktop identity headers used on SDK endpoints,
// so NO request from this plugin ever leaves with Bun/<ver> or mismatched Electron/Python identities.
function __rSrOfficialBrowserUaV34() {
  return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) raccoon-office-desktop/1.3.7 Chrome/146.0.7680.72 Electron/41.0.1 Safari/537.36"
}
function officialControlHeaders(token, extra = {}) { // raccoon antirisk v3.4 official parity root seal (local patch)
  const h = {
    "accept": "application/json",
    "user-agent": __rSrOfficialBrowserUaV34(),
  }
  for (const [k, v] of Object.entries(extra || {})) {
    if (v === undefined || v === null || v === "") continue
    const lk = String(k).toLowerCase()
    if (lk === "content-type" || lk === "x-org-code" || lk === "x-xsrf-token" || lk === "x-client-platform" || lk === "x-client-version" || lk === "x-raccoon-language") h[lk] = String(v) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  }
  if (token) h["authorization"] = "Bearer " + String(token).replace(/^Bearer\s+/i, "").trim()
  return h
}
function __rSrCleanCtrlFetchHeadersV34(incoming, method, hasBody, token) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  const extra = {}
  try {
    const ih = new Headers(incoming || {})
    const ct = ih.get("content-type") || ""
    if (ct && (hasBody || String(method || "GET").toUpperCase() !== "GET")) extra["content-type"] = ct.includes("json") ? ct : "application/json"
    for (const __k345 of ["x-client-platform", "x-client-version", "x-raccoon-language", "x-org-code", "x-xsrf-token"]) {
      const __v345 = ih.get(__k345) || ""
      if (__v345) extra[__k345] = __v345
    }
  } catch {}
  return officialControlHeaders(token || "", extra)
}

const __rSrLoginAlsV341 = (() => { try { const m = process.getBuiltinModule ? process.getBuiltinModule("node:async_hooks") : null; return m ? new m.AsyncLocalStorage() : null } catch { return null } })()
function __rSrCurrentLoginProxyV341() { return undefined } // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch) (no ALS enterWith root leak)
function __rSrSetLoginProxyCtxV341(val) {
  globalThis.__raccoonLoginExchangeProxy = val
}
function __rSrLoginProxyInitV341(proxyUrl) {
  let px = ""
  if (typeof proxyUrl === "string" && proxyUrl !== "__DIRECT__") px = proxyUrl
  else if (proxyUrl === undefined) { const ap = __rSrCurrentLoginProxyV341(); if (typeof ap === "string" && ap !== "__DIRECT__") px = ap }
  return { ...(process.versions.bun ? { proxy: px } : {}) }
}

function __rSrCtrlCoolStateV32() {
  return globalThis.__raccoonCtrlCoolV32 || (globalThis.__raccoonCtrlCoolV32 = { catalogBadUntil: {}, usageCache: new Map(), usageBadUntil: {} })
}
function __rSrMarkCtrlResponseV32(kind, tokenSub, status, bodyText) {
  try {
    const st = __rSrCtrlCoolStateV32()
    const bad = status === 429 || status === 403 || status === 401 || status >= 500 || /200109|200108|200114/.test(String(bodyText || "")) // raccoon antirisk v3.2.1 header merge seal + bills/catalog guard (local patch) 403/200114 included
    if (kind === "catalog" && tokenSub) {
      if (bad) st.catalogBadUntil[tokenSub] = Date.now() + (status === 401 ? 5 * 60e3 : 30 * 60e3)
      else if (status === 200) delete st.catalogBadUntil[tokenSub]
    }
    if (kind === "usage" && tokenSub && bad) {
      st.usageBadUntil[tokenSub] = Date.now() + (status === 401 ? 5 * 60e3 : 30 * 60e3)
    }
  } catch {}
}

const FALLBACK_MODELS = [
  { id: "raccoon-8c4485", name: "Raccoon-Work", context: 1_000_000, output: 100_000, images: true, reasoning: true, rate: 1, free: false },
  { id: "raccoon-19b265", name: "Raccoon-Work-260817-A", context: 1_000_000, output: 100_000, images: false, reasoning: true, rate: 1, free: false },
  { id: "raccoon-405a1c", name: "Raccoon-Work-260817-B", context: 1_000_000, output: 100_000, images: false, reasoning: false, rate: 1, free: false },
  { id: "sn-sensenova-6-8-flash", name: "SenseNova-6.8-Flash", context: 256_000, output: 63_999, images: true, reasoning: true, rate: 0, rateWas: 0.5, free: true },
  { id: "sn-sensenova-6-8-flash-lite", name: "SenseNova-6.8-Flash-Lite", context: 256_000, output: 63_999, images: true, reasoning: true, rate: 0, rateWas: 0.5, free: true },
  { id: "sn-glm-5-3", name: "GLM-5-3", context: 1_000_000, output: 100_000, images: true, reasoning: true, rate: 0.75, free: false },
  { id: "sn-kimi-k3", name: "Kimi-K3", context: 1_000_000, output: 100_000, images: true, reasoning: true, rate: 1, free: false },
  { id: "sn-glm-5-3-flash", name: "GLM-5-3-Flash", context: 1_000_000, output: 100_000, images: false, reasoning: true, rate: 0.2, free: false },
  { id: "sn-deepseek-v4-1-flash", name: "DeepSeek-V4.1-Flash", context: 1_000_000, output: 100_000, images: false, reasoning: true, rate: 0.25, free: false },
  { id: "raccoon-chat-ml-5-5", name: "Raccoon Chat (默认)", context: 180_000, output: 80_000, images: false, reasoning: true, rate: 1, free: false },
]

// ---- JWT helpers ------------------------------------------------------------

function stripBearer(value) {
  return String(value ?? "").trim().replace(/^Bearer\s+/i, "").trim()
}

function decodeJwtClaims(token) {
  const raw = stripBearer(token)
  const parts = raw.split(".")
  if (parts.length < 2 || !parts[1]) return null
  try {
    const json = Buffer.from(parts[1], "base64url").toString("utf8")
    const obj = JSON.parse(json)
    return obj && typeof obj === "object" && !Array.isArray(obj) ? obj : null
  } catch {
    return null
  }
}

function jwtExpiryMs(token) {
  const claims = decodeJwtClaims(token)
  const exp = Number(claims?.exp)
  return Number.isFinite(exp) && exp > 0 ? exp * 1000 : 0
}

function hexIdToDecimal(val) {
  const raw = String(val ?? "").trim().replace(/^0x/i, "")
  if (!raw || !/^[0-9a-fA-F]+$/.test(raw)) return ""
  try {
    return BigInt("0x" + raw).toString(10)
  } catch {
    return ""
  }
}

function extractUserId(claims) {
  if (!claims) return ""
  for (const k of ["sid", "iss"]) {
    const dec = hexIdToDecimal(claims[k])
    if (dec) return dec
  }
  for (const k of ["sub", "id", "user_id"]) {
    const s = String(claims[k] ?? "").trim()
    if (s) return s
  }
  return ""
}

function extractDisplayName(claims) {
  return String(claims?.name ?? "").trim()
}

// ---- the card's name --------------------------------------------------------

/**
 * A phone number as the cards show it: `86 13800138000` / `0086-…` / bare /
 * already masked → `138****8000`.
 */
function maskPhone(raw) {
  let digits = String(raw ?? "").replace(/\D/g, "")
  if (digits.startsWith("0086") && digits.length - 4 >= 7) digits = digits.slice(4)
  else if (digits.startsWith("86") && digits.length - 2 >= 7) digits = digits.slice(2)
  // a phone is 11 digits; a shorter run is not a number to mask
  if (digits.length < 11) return ""
  return `${digits.slice(0, 3)}****${digits.slice(-4)}`
}

// One read per token, re-read after PHONE_TTL_MS; stale entries are dropped
// when the map passes PHONE_CAP, so it does not grow for the life of the host.
const PHONE_CAP = 2048
const phoneByToken = new Map()
const PHONE_TTL_MS = 6 * 60 * 60 * 1000

/**
 * The account's own phone number, read from the web API with the token the
 * sign-in already holds (`GET /api/web/auth/v1/user_info` answers `data.phone`,
 * measured `13800138000` on an `sms`-registered account).
 *
 * The JWT names the signer only by `Raccoon-pu-<uuid>` — an id, not a name —
 * so the card used to show that string. Best effort: no token, a refusal or an
 * answer without a number leaves the JWT's name on the card, and never costs a
 * sign-in.
 */
async function accountPhoneOf(access, proxyUrl = undefined) { /* raccoon per-account proxy binding fidelity v1 (local patch) */ /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const token = stripBearer(access)
  if (!token) return ""
  const hit = phoneByToken.get(token)
  if (hit && Date.now() - hit.at < PHONE_TTL_MS) return hit.phone
  try {
    const __pUrl = proxyUrl === "__DIRECT__" ? "" : proxyUrl
    const __doU = () => __v347FetchAuto(`${mainOrigin()}/api/web/auth/v1/user_info`, __pUrl === undefined ? "" : __pUrl, {
      headers: officialControlHeaders(token, { Accept: "application/json" }),
      signal: AbortSignal.timeout(15_000),
    })
    let res = await __doU()
    let payload = await res.json().catch(() => null)
    if (Number(payload?.code) === 200901 && __v347IsIamToken(token)) {
      if (await __v347EnsureIamConfirm(token, __pUrl)) {
        res = await __doU()
        payload = await res.json().catch(() => null)
      }
    }
    if (!res.ok) return ""
    const phone = maskPhone(payload?.data?.phone)
    if (phone) {
      if (phoneByToken.size >= PHONE_CAP) {
        for (const [k, v] of phoneByToken) if (Date.now() - v.at >= PHONE_TTL_MS) phoneByToken.delete(k)
        if (phoneByToken.size >= PHONE_CAP * 2) phoneByToken.clear()
      }
      phoneByToken.set(token, { at: Date.now(), phone })
    }
    return phone
  } catch {
    return ""
  }
}

function vendorErrorText(payload, fallback) {
  for (const k of ["details", "message", "msg"]) {
    if (typeof payload?.[k] === "string" && payload[k].trim()) return payload[k].trim()
  }
  if (typeof payload?.error?.message === "string" && payload.error.message.trim()) {
    return payload.error.message.trim()
  }
  return fallback
}

// replySaid is what a reply's body says when vendorErrorText finds no message
// in its JSON: the first ~200 characters of a body that isn't JSON, an HTML
// page's tags dropped and whitespace collapsed, a token-like run masked. A
// failed check-in's card and magpie's log then say more than the status
// (plugins#2342). "" for an empty body and for one that is JSON, which read
// as before.
const SAID_MAX = 200
const HTML_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  plus: "+",
  sol: "/",
  equals: "=",
  bsol: "\\",
  percnt: "%",
  colon: ":",
  semi: ";",
  comma: ",",
  period: ".",
  lowbar: "_",
  hyphen: "-",
  dash: "-",
  tilde: "~",
  quest: "?",
  num: "#",
}

function decodeHtmlOnce(text) {
  return text.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,8}));/gi, (full, dec, hex, named) => {
    if (dec !== undefined) {
      const cp = Number(dec)
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full
    }
    if (hex !== undefined) {
      const cp = Number.parseInt(hex, 16)
      return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full
    }
    return HTML_ENTITIES[named.toLowerCase()] ?? full
  })
}

function decodeHtmlEntities(text) {
  const s = String(text ?? "")
  if (!s.includes("&")) return s
  const once = decodeHtmlOnce(s)
  return once.includes("&") ? decodeHtmlOnce(once) : once
}

function secretForms(secret) {
  const bases = new Set()
  const s = String(secret ?? "").trim()
  if (s.length >= 8) bases.add(s)
  if (/%[0-9a-f]{2}/i.test(s)) {
    try {
      const dec = decodeURIComponent(s).trim()
      if (dec.length >= 8) bases.add(dec)
    } catch {}
  }
  const forms = new Set()
  for (const base of bases) {
    const jsonEsc = JSON.stringify(base).slice(1, -1)
    const uriComp = encodeURIComponent(base)
    const uri = encodeURI(base)
    for (const f of [
      base,
      base.replaceAll("/", "\\/"),
      jsonEsc,
      jsonEsc.replaceAll("/", "\\/"),
      uriComp,
      uriComp.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
      uriComp.replaceAll("%20", "+"),
      uri,
      uri.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()),
    ]) {
      if (f.length >= 8) forms.add(f)
    }
  }
  return [...forms].sort((a, b) => b.length - a.length)
}

function maskSaid(text, secret, max = SAID_MAX) {
  let said = decodeHtmlEntities(text).replace(/\s+/g, " ").trim()
  if (!said) return ""
  for (const form of secretForms(secret)) said = said.replaceAll(form, "…")
  said = said
    .replace(/eyJ[A-Za-z0-9_-]{6,}(?:\.|%2[eE])[A-Za-z0-9_-]{6,}(?:(?:\.|%2[eE])[A-Za-z0-9_-]*)?/g, "…")
    .replace(/\b(bearer)(?:\s+|%20)+[^\s"'\\,<>;）)]+/gi, "$1 …")
  return said.length > max ? `${said.slice(0, max).trimEnd()}…` : said
}

function replySaid(text, secret) {
  const raw = String(text ?? "").trim()
  if (!raw) return ""
  try {
    JSON.parse(raw)
    return ""
  } catch {}
  const head = raw.slice(0, 16384) // a page's start is enough for its first words
  const plain = /^\s*</.test(head) ? head.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ") : head
  return maskSaid(plain, secret)
}

// vendorSaid is vendorErrorText's words, and what the reply's body says when
// it has none of them.
function vendorSaid(payload, fallback, text, secret) {
  const fromJson = vendorErrorText(payload, "")
  const said = fromJson ? maskSaid(fromJson, secret) : fallback
  const more = replySaid(text, secret)
  return more ? `${said}：${more}` : said
}

// ---- Desktop auth.json (read-only) ------------------------------------------
//
// The desktop app has moved this file between releases. Builds that keep a
// client profile (1.1.x) put the box-agent home inside it and write
// <profile>/agent/config/auth.json, with the profile at
//   Windows: %USERPROFILE%\.office-raccoon (moved there from %APPDATA%)
//   macOS:   ~/Library/Application Support/office-raccoon
// (clientProfile.ts: openDefaultClientProfile, app.getPath("appData")).
// Older installs, and a profile the app still treats as legacy user data,
// keep ~/.box-agent/config/auth.json. Every layout is read, the profile ones
// first, so either build is picked up without an env override.

// The arguments are for tests: Bun reads homedir() once, at start.
function appDataDir(home, platform, env) {
  if (platform === "win32") return String(env.APPDATA ?? "").trim() || join(home, "AppData", "Roaming")
  if (platform === "darwin") return join(home, "Library", "Application Support")
  return String(env.XDG_CONFIG_HOME ?? "").trim() || join(home, ".config")
}

function desktopAuthCandidates(home = homedir(), platform = process.platform, env = process.env) {
  for (const envKey of ["RACCOON_BOX_AGENT_CONFIG_DIR", "BOX_AGENT_CONFIG_DIR"]) {
    const v = String(env[envKey] ?? "").trim()
    if (v) return [join(v, "auth.json")]
  }
  const profiles = [join(appDataDir(home, platform, env), "office-raccoon")]
  if (platform === "win32") profiles.unshift(join(home, ".office-raccoon"))
  return [
    ...profiles.map((p) => join(p, "agent", "config", "auth.json")),
    join(home, ".box-agent", "config", "auth.json"),
  ]
}

// The first candidate that is a file, else the first (which then reads as
// not signed in).
function desktopAuthPath(candidates = desktopAuthCandidates()) {
  for (const candidate of candidates) {
    try {
      if (statSync(candidate).isFile()) return candidate
    } catch {}
  }
  return candidates[0]
}

function readDesktopAuth() {
  const p = desktopAuthPath()
  try {
    const st = statSync(p)
    if (!st.isFile() || st.size <= 0 || st.size > 256 * 1024) return null
    const raw = JSON.parse(readFileSync(p, "utf8"))
    const access = stripBearer(raw?.access_token)
    if (!access) return null
    const claims = decodeJwtClaims(access)
    const uid = extractUserId(claims)
    const name = extractDisplayName(claims)
    const expires = jwtExpiryMs(access)
    return {
      access,
      refresh: "",
      expires,
      uid,
      name: name || (uid ? `Raccoon-${uid}` : PROVIDER_NAME),
      source: "desktop",
    }
  } catch {
    return null
  }
}

// ---- Token refresh (single-flight) ------------------------------------------

const renewing = new Map()
const renewed = new Map()

async function callRefreshApi(refreshToken, accessToken = "") { /* raccoon antirisk v3.4.5 round2 seal (local patch) */ /* raccoon antirisk v3.4.4 final seal (local patch) */ /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const __rfInitV347 = {
    method: "POST",
    headers: officialControlHeaders(String(accessToken || "").replace(/^Bearer\s+/i, "").trim(), { "Content-Type": "application/json" }),
    body: JSON.stringify({ refresh_token: String(refreshToken || "").replace(/^Bearer\s+/i, "").trim() }),
    signal: AbortSignal.timeout(30_000),
  }
  const res = await __v347FetchAuto(`${authBase()}/refresh`, "", __rfInitV347)
  const text = await res.text()
  let payload = {}
  try {
    payload = JSON.parse(text) ?? {}
  } catch {}
  const bcV347 = __v347BizCode(payload)
  if (!res.ok || (typeof payload?.code === "number" && payload.code !== 0)) {
    const msg = vendorSaid(payload, `HTTP ${res.status}`, text, refreshToken)
    const err = new Error(`商汤刷新 Token 失败: ${msg}`)
    err.status = res.status
    if (__v347IsRefreshExpired(res.status, payload)) err.signIn = "expired"
    if (bcV347 === "200009") { err.signIn = "expired"; err.disabled = true }
    throw err
  }
  const data = payload?.data ?? {}
  const access = stripBearer(data?.access_token)
  if (!access) {
    if (__v347IsRefreshExpired(res.status, payload)) { const eX = new Error(`商汤刷新 Token 失败: 登录态已过期`); eX.status = 401; eX.signIn = "expired"; throw eX }
    const fromJson = vendorErrorText(payload, "")
    const msg = (fromJson ? maskSaid(fromJson, refreshToken) : "") || "未返回新 Token"
    const err = new Error(`商汤刷新 Token 失败: ${msg}`)
    err.status = res.status || 200
    throw err
  }
  const refresh = stripBearer(data?.refresh_token) || refreshToken
  const expires = jwtExpiryMs(access)
  const claims = decodeJwtClaims(access)
  const uid = extractUserId(claims)
  const name = extractDisplayName(claims)
  return { access, refresh, expires, ...(uid ? { uid } : {}), ...(name ? { name } : {}) }
}

// Global per-refresh-token in-flight map shared by currentAuth and any helper so same rt never spent twice concurrently in this process.
const __v347RtInflight = (globalThis.__v347RtInflight || (globalThis.__v347RtInflight = new Map()))
async function renewToken(a, save, opts = {}) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const key = a.refresh
  const keep = async (next) => {
    const merged = { ...a, ...next }
    if (next.access !== a.access || next.refresh !== a.refresh) await save?.(merged)
    return merged
  }
  const done = renewed.get(key)
  if (done && Date.now() - done.at < KEEP_RENEWED_MS) return keep(done.next)
  let inflight = __v347RtInflight.get(key)
  if (!inflight) {
    inflight = (async () => {
      return await __v347RunUnderRenewLock(opts.client || null, opts.slotKey || "ra" + "ccoon", async () => {
        // Another writer may have completed renewal while we waited on the lock: adopt newer stored token if available
        let cur = null
        try { cur = typeof opts.getAuth === "function" ? await opts.getAuth() : null } catch {}
        const diskCur = __v347FindFreshOnDisk(opts.slotKey || "", cur?.uid || a.uid || "", a.access)
        if (diskCur && diskCur.access && diskCur.access !== a.access && Number(diskCur.expires || 0) > Date.now() + 30000) {
          return { access: diskCur.access, refresh: diskCur.refresh || key, expires: Number(diskCur.expires || 0) || jwtExpiryMs(diskCur.access) }
        }
        const rtNow = (cur && cur.refresh && cur.refresh !== key && cur.access !== a.access) ? cur.refresh : key
        const next = await callRefreshApi(rtNow, cur?.access || a.access)
        renewed.set(key, { next, at: Date.now() })
        return next
      }, opts.host === true)
    })().then((v) => keep(v)).finally(() => { try { if (__v347RtInflight.get(key) === inflight) __v347RtInflight.delete(key) } catch {} }); /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    __v347RtInflight.set(key, inflight);
    return await inflight;
  }
  return keep(await inflight)
}

function __v347FindFreshOnDisk(slotKeyHint, uid, excludeAccess) {
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const raw = JSON.parse(__fs347.readFileSync(cfgDir + "/plugin-auth.json", "utf8")) || {}
    const keys = slotKeyHint ? [slotKeyHint] : [Object.keys(raw).find(k => k === "ra" + "ccoon"), ...Object.keys(raw).filter(k => k.startsWith("ra" + "ccoon" + ":"))]
    for (const k of keys) {
      if (!k) continue
      const v = raw[k]
      if (!v || typeof v !== "object" || !v.access || v.access === excludeAccess || v.source === "desktop") continue
      const sub = __rSrJwtSubV38(v.access) || v.uid || ""
      if (uid && sub && sub !== uid && String(uid).startsWith("pu-")) continue
      return v
    }
  } catch {}
  return null
}

// SETTLE_MS are the waits, one after another, for a save another process
// of magpie's may be making when Raccoon turned a refresh token away: the
// two spent it at once, and the one Raccoon answered saves what it got a
// moment after. The sign-in is expired only once the store still holds the
// token turned away after them (plugins#1909).
const SETTLE_MS = [250, 500, 750]

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// storedNewer is the sign-in as stored now when it holds a refresh token
// other than those named (spent ones), waiting SETTLE_MS for one; else
// undefined.
async function storedNewer(getAuth, ...spent) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  for (const ms of [0, 200, 400, 600, 800]) {
    if (ms) await sleep(ms)
    const now = await getAuth().catch(() => undefined)
    if (now?.type === "oauth" && now.access && now.source !== "desktop" && !spent.includes(now.access)) return now /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
  }
}



// unsaved is the renewals whose save failed, by the refresh token the store
// held (the one each spent): while the store still holds it, the renewal is
// used and saved again. Another renewal saved meanwhile stands.
const unsaved = new Map()

// saveRenewed keeps a renewed sign-in, tried three times: Raccoon has spent
// the refresh token it replaces, so one that never reaches the store signs
// the account out at the next start (plugins#1909). One that fails is said
// in magpie's log and kept in unsaved. true when saved, false when not,
// undefined with no store.
async function saveRenewed(client, body, spent) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  if (typeof client?.auth?.set !== "function") return undefined
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const disk = JSON.parse(__fs347.readFileSync(cfgDir + "/plugin-auth.json", "utf8")) || {}
    let cur = null, __bySpentV348 = false /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    for (const v of Object.values(disk)) {
      if (!v || typeof v !== "object" || !v.access) continue
      if (spent && (v.access === spent || v.refresh === spent)) { cur = v; __bySpentV348 = true; break }
    }
    if (cur && __bySpentV348 && body?.access && cur.access !== body.access) {
      const spentStill = !spent || cur.access === spent || cur.refresh === spent
      const iatCur = __rSrJwtIatMsV3(cur.access), iatBody = __rSrJwtIatMsV3(body.access)
      if (!spentStill || (iatCur && iatBody && iatCur > iatBody)) {
        return cur // adopt disk newer record
      }
    }
  } catch {}
  let why
  for (let i = 0; i < 3; i++) {
    if (i) await sleep(100 * i)
    try {
      await client.auth.set({ path: { id: PROVIDER_ID }, body })
      return true
    } catch (e) {
      why = e
    }
  }
  try {
    await client.app?.log?.({ body: { service: PROVIDER_ID, level: "error", message: `saving the renewed Raccoon sign-in: ${why?.message ?? why}; tried again at its next renewal` } })
  } catch {}
  if (spent) {
    for (const [k, v] of unsaved) if (v.refresh === spent) unsaved.set(k, body)
    unsaved.set(spent, body)
    while (unsaved.size > 32) unsaved.delete(unsaved.keys().next().value)
  }
  return false
}

function isStale(a, marginMs = EARLY_MS) {
  const exp = Number(a?.expires) || jwtExpiryMs(a?.access)
  return exp > 0 && Date.now() >= exp - marginMs
}

// Desktop sign-in is strictly read-only: never write the app's auth.json
// and never spend the desktop app's refresh token. The app holds one account
// at a time, so a seat keeps the token it was signed in with, saved on its own
// record through the client (as kiro does), and reads the app only to take a
// newer token for that same account. The app's current account never stands in
// for a seat it does not name: a seat answered with another account's token
// was billed to the wrong account and reported that account's credits, with
// nothing anywhere saying so (plugins #166).
//
// sameAccount says whether a seat names the account the app holds now. A uid
// the read token does not carry never agrees: the seat's own token is used, or
// the seat asks to be signed in again, rather than being answered with
// credentials it cannot be shown to own. A seat that names no account at all
// has nothing to protect and means the app's own account.
function sameAccount(seat, read) {
  if (!read) return false
  if (seat?.uid) return !!read.uid && String(seat.uid) === String(read.uid)
  // accountId is the identity, as on main: the seat's own name is what the
  // app's read carries for the same account.
  if (seat?.accountId) return !!read.name && String(seat.accountId) === String(read.name)
  return true
}

// ---- Phone + password sign-in ------------------------------------------------
// The login page encrypts phone and password with AES-CFB using config.publicKey
// (senseraccoon2023) and base64(IV + ciphertext), no padding.
const PASSWORD_PUBLIC_KEY = "senseraccoon2023"

function encryptCredential(value, key = PASSWORD_PUBLIC_KEY) {
  const raw = Buffer.from(String(key), "utf8")
  if (![16, 24, 32].includes(raw.length)) throw new Error("INVALID_ENCRYPTION_CONFIG")
  const iv = randomBytes(16)
  const cipher = createCipheriv(`aes-${raw.length * 8}-cfb`, raw, iv)
  return Buffer.concat([iv, cipher.update(String(value), "utf8"), cipher.final()]).toString("base64")
}

// The nation codes the password endpoint takes: the login page's own
// regions list (中国大陆 / 中国香港 / 中国澳门 / 日本), and nothing else —
// every other code answers COMMON_NATION_CODE_UNSUPPORTED. Longest first,
// so +852 is read as +852 and not +85.
const NATION_CODES = ["+852", "+853", "+86", "+81"]
const DEFAULT_NATION = "+86"

// Splits what a person types into the code the vendor wants and the number
// after it. A listed code is taken as a whole; a number with no + is the
// mainland's. Any other code is reported rather than truncated to its first
// digit — "+44…" used to split as +4 and "+886…" as +8, which the endpoint
// then refused as an unsupported nation code while naming a code the person
// never typed.
function splitPhone(raw) {
  const text = String(raw ?? "").trim().replace(/[\s-]/g, "")
  if (!text.startsWith("+")) {
    if (!/^\d{6,15}$/.test(text)) throw new Error("手机号格式不正确")
    return { nation: DEFAULT_NATION, phone: text }
  }
  for (const code of NATION_CODES) {
    if (!text.startsWith(code)) continue
    const phone = text.slice(code.length)
    if (!/^\d{6,15}$/.test(phone)) throw new Error("手机号格式不正确")
    return { nation: code, phone }
  }
  // The typed code is not guessed: a greedy +\d{1,3} would read +16505551234
  // as +165. The number as typed is what the message shows.
  throw new Error(`商汤小浣熊的密码登录只支持 ${NATION_CODES.join(" / ")}，不支持 ${text}`)
}

// ---- per-account proxy binding fidelity helpers ----
function __raccoonReadPxJsonV1() {
  try {
    const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    return JSON.parse(readFileSync(cfg + "/raccoon-proxies.json", "utf8")) || {}
  } catch { return {} }
}
function __raccoonPhoneKeysV1(rawPhone) {
  const keys = []
  const push = (k) => { const s = String(k || "").trim(); if (s && !keys.includes(s)) keys.push(s) }
  push(rawPhone)
  push(String(rawPhone || "").trim().replace(/[\s-]/g, ""))
  try { const sp = splitPhone(rawPhone); push(sp.phone); push(maskPhone(sp.phone)) } catch {}
  let digits = String(rawPhone || "").replace(/\D/g, "")
  if (digits.startsWith("0086")) digits = digits.slice(4)
  else if (digits.startsWith("86") && digits.length >= 13) digits = digits.slice(2)
  if (digits.length >= 7) {
    push(digits)
    if (digits.length >= 11) push(digits.slice(0, 3) + "****" + digits.slice(-4))
  }
  return keys
}
function __raccoonMatchAccEntryV1(acc, rawPhone) {
  if (!acc || typeof acc !== "object") return ""
  const keys = __raccoonPhoneKeysV1(rawPhone)
  for (const k of keys) { if (typeof acc[k] === "string" && acc[k]) return acc[k] }
  const keySet = new Set(keys)
  let digits = String(rawPhone || "").replace(/\D/g, "")
  if (digits.startsWith("0086")) digits = digits.slice(4)
  else if (digits.startsWith("86") && digits.length >= 13) digits = digits.slice(2)
  const pre = digits.length >= 11 ? digits.slice(0, 3) : "", suf = digits.length >= 11 ? digits.slice(-4) : ""
  for (const [k, v] of Object.entries(acc)) {
    if (typeof v !== "string" || !v) continue
    if (keySet.has(k)) return v
    if (pre && suf && k.includes("****")) {
      const parts = k.split("****")
      if (parts.length === 2 && parts[0] === pre && parts[1] === suf) return v
    }
  }
  return ""
}
function __raccoonDefaultProxyV1(j) {
  const acc = (j && j.accounts && typeof j.accounts === "object") ? j.accounts : {}
  const d = (typeof j?.default === "string" && j.default) || (typeof acc.default === "string" && acc.default) || ""
  return d || "http://127.0.0.1:18301"
}
function __raccoonResolveLoginProxyV1(rawPhone) {
  if (__raccoonAllDirectV5()) return { proxy: "", bound: true } // raccoon all-direct + per-profile fingerprint v5 (local patch)
  if (process.env.RACCOON_LOGIN_DIRECT === "1") return { proxy: "", bound: true }
  if (process.env.RACCOON_LOGIN_PROXY) return { proxy: process.env.RACCOON_LOGIN_PROXY, bound: false } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const j = __raccoonReadPxJsonV1()
  const acc = (j && j.accounts && typeof j.accounts === "object") ? j.accounts : {}
  const directHit = __raccoonMatchAccEntryV1(acc, rawPhone)
  if (directHit) return { proxy: directHit, bound: true }
  const keys = __raccoonPhoneKeysV1(rawPhone)
  const keySet = new Set(keys)
  const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  // plugin-auth stored accounts: bridge phone <-> uid so pool:uid24 bindings are found
  try {
    const raw = JSON.parse(readFileSync(cfg + "/plugin-auth.json", "utf8")) || {}
    for (const [k, v] of Object.entries(raw)) {
      if (!v || typeof v !== "object") continue
      const isR = k === "raccoon" || String(k).startsWith("raccoon#") || String(v.accountId || "").startsWith("Raccoon-")
      if (!isR) continue
      const vp = String(v.phone || v.cardName || "")
      if (!keySet.has(vp) && !__raccoonMatchAccEntryV1({ [vp]: "1" }, rawPhone)) continue
      const poolKey = "pool:" + String(v.uid || k).slice(0, 24)
      if (typeof acc[poolKey] === "string" && acc[poolKey]) return { proxy: acc[poolKey], bound: true }
      if (v.uid && typeof acc[v.uid] === "string" && acc[v.uid]) return { proxy: acc[v.uid], bound: true }
    }
  } catch {}
  // Chrome login map: explicit direct or recorded proxyUrl/profile for this phone/uid
  try {
    const m = JSON.parse(readFileSync(cfg + "/chrome-login-accounts.json", "utf8")) || {}
    const bp = m.byPhone || {}, bu = m.byUid || {}
    for (const k of keys) {
      const e = bp[k]
      if (e && typeof e === "object") {
        if (e.direct) return { proxy: "", bound: true }
        if (e.proxyUrl) {
          const pk = e.uid ? acc["pool:" + String(e.uid).slice(0, 24)] : ""
          return { proxy: pk || e.proxyUrl, bound: true }
        }
      }
    }
  } catch {}
  return { proxy: __raccoonDefaultProxyV1(j), bound: false }
}
function __raccoonPersistLoginProxyV1(auth, proxyUrl, alreadyBound) {
  if (proxyUrl === "__DIRECT__") proxyUrl = ""
  if (!proxyUrl || !auth || typeof auth !== "object") return
  if (alreadyBound) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    if (!auth.uid) return
    try {
      const cfgDir0 = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
      const fp0 = cfgDir0 + "/raccoonproxies.json"
      const j0 = JSON.parse(__fs347.readFileSync(fp0, "utf8"))
      const acc0 = (j0.accounts && typeof j0.accounts === "object") ? j0.accounts : {}
      const pk0 = "pool:" + String(auth.uid).slice(0, 24)
      if (!acc0[pk0]) {
        j0.accounts = { ...acc0, [pk0]: proxyUrl }
        if (auth.phone && !acc0[auth.phone]) j0.accounts[auth.phone] = proxyUrl
        const tmp0 = fp0 + ".tmp." + process.pid
        __fs347.writeFileSync(tmp0, JSON.stringify(j0, null, 2), "utf8")
        __fs347.renameSync(tmp0, fp0)
      }
    } catch {}
    return
  }
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const pxFile = cfgDir + "/raccoon-proxies.json"
  const lockDir = __rSrPxLockV40(cfgDir)
  if (!lockDir) return
  try {
    const j = __raccoonReadPxJsonV1()
    const acc = Object.assign({}, (j.accounts && typeof j.accounts === "object") ? j.accounts : {})
    let changed = false
    if (auth.phone && typeof acc[auth.phone] !== "string") { acc[auth.phone] = proxyUrl; changed = true }
    else if (auth.phone && acc[auth.phone] !== proxyUrl && !acc[auth.phone]) { acc[auth.phone] = proxyUrl; changed = true }
    if (auth.uid) {
      const pk = "pool:" + String(auth.uid).slice(0, 24)
      if (!acc[pk]) { acc[pk] = proxyUrl; changed = true }
    }
    if (changed) { j.accounts = acc; __rSrPxWriteAtomicV40(pxFile, j, cfgDir) }
  } catch {} finally { __rSrPxUnlockV40(lockDir) }
}
async function passwordSignIn(rawPhone, password) {
  const { nation, phone } = splitPhone(rawPhone)
  if (!password) throw new Error("密码不能为空")
  const __pwDirect = process.env.RACCOON_LOGIN_DIRECT === "1" // raccoon chrome login persistent profile v1 (local patch)
  const __rslV1 = __raccoonResolveLoginProxyV1(rawPhone)
  const __pwProxyV39 = __pwDirect ? "" : (__rslV1.proxy || "")
  const __pwInitV1 = { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    method: "POST",
    headers: officialControlHeaders("", { "Content-Type": "application/json", Accept: "application/json", Origin: mainOrigin(), Referer: `${mainOrigin()}/login` }),
    body: JSON.stringify({ nation_code: nation, phone: encryptCredential(phone), password: encryptCredential(password) }),
    signal: AbortSignal.timeout(30_000),
  }
  const res = await __v347FetchProxied(`${mainOrigin()}/api/iam/v1/auth/login/password/phone`, __pwProxyV39, __pwInitV1)
  const payload = await res.json().catch(() => ({}))
  const data = payload?.data ?? {}
  const access = stripBearer(data?.access_token)
  if (!res.ok || !access) throw new Error(vendorErrorText(payload, `手机号密码登录失败 (HTTP ${res.status})`))
  const auth = await toSuccessAuth(access, stripBearer(data?.refresh_token), {}, process.versions.bun ? __pwProxyV39 : undefined)
  try { __raccoonPersistLoginProxyV1(auth, __pwProxyV39, __rslV1.bound || __pwDirect) } catch {}
  return auth
}


// opts.getAuth reads the store again (the request path, usage, checkin): a
// refresh token Raccoon turned away is then waited on for another process's
// save. opts.host is magpie's auth.refresh, which saves what it gives itself.
async function currentAuth(client, auth, force = false, opts = {}) {
  if (auth?.source === "desktop") {
    const d = readDesktopAuth()
    // the app holds this seat's account: its token is the newest there is,
    // and a seat asked again after a refusal takes it
    if (sameAccount(auth, d) && !isStale(d, EARLY_MS)) {
      let next = { ...auth, ...d }
      if (d.access && d.access !== auth.access) {
        // A desktop seat stored by an earlier version is named `Raccoon-pu-…`:
        // when the app's token changes, read the phone and keep it on the
        // record (magpie replaces an account only at sign-in, merging fields
        // on renewal).
        const phone = await accountPhoneOf(d.access)
        if (phone) next = { ...next, phone, cardName: phone }
        try {
          await client?.auth?.set?.({ path: { id: PROVIDER_ID }, body: next })
        } catch {}
      }
      return { a: next, didRenew: false }
    }
    // the app holds another account, or none: this seat goes on with the
    // token it was signed in with until that token ends
    if (!force && auth.access && !isStale(auth, EARLY_MS)) return { a: { ...auth }, didRenew: false }
    if (sameAccount(auth, d)) {
      const err = new Error("商汤小浣熊桌面端登录态已过期，请打开商汤小浣熊客户端重新登录")
      err.signIn = "expired"
      throw err
    }
    const err = new Error(
      d ? "商汤小浣熊桌面端已切换为其他账号，请重新登录" : "商汤小浣熊桌面端未登录，请打开商汤小浣熊客户端登录",
    )
    err.signIn = "expired"
    throw err
  }

  let __adoptedDiskV347 = null /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const save = opts.host
    ? async (body) => {
        try { await client?.auth?.set?.({ path: { id: PROVIDER_ID }, body }) } catch {}
      }
    : async (body) => {
        const r = await saveRenewed(client, body, auth.refresh)
        if (r && typeof r === "object" && r.access && r.access !== body.access) __adoptedDiskV347 = r
        return r
      }
  // a renewal whose save failed: saved now, the store still holding the
  // token it spent; magpie's auth.refresh (host) is given it to save
  let base = auth
  const left = auth.refresh ? unsaved.get(auth.refresh) : undefined
  if (left) {
    base = { ...auth, ...left }
    if (!opts.host) { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
      const __rLeftV3471 = await saveRenewed(client, base, auth.refresh)
      if (__rLeftV3471 && typeof __rLeftV3471 === "object" && __rLeftV3471.access) {
        base = { ...auth, ...__rLeftV3471 }
        unsaved.delete(auth.refresh)
      } else if (__rLeftV3471) {
        unsaved.delete(auth.refresh)
      }
    }
  }
  let a = { ...base }
  for (let i = 0; i < 8 && a.refresh; i++) {
    const d = renewed.get(a.refresh)
    if (!d || Date.now() - d.at >= KEEP_RENEWED_MS) break
    a = { ...a, ...d.next }
  }
  if (!a.expires && a.access) a.expires = jwtExpiryMs(a.access)
  const alreadyRenewed = a.access !== auth.access || a.refresh !== auth.refresh
  if ((alreadyRenewed || !force) && !isStale(a, EARLY_MS)) {
    if (a.access !== base.access || a.refresh !== base.refresh) { await save(a); if (__adoptedDiskV347) return { a: { ...a, ...__adoptedDiskV347 }, didRenew: true } } /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    return { a, didRenew: alreadyRenewed }
  }
  if (!a.refresh) {
    if (!force && a.access && (!a.expires || Date.now() < a.expires)) return { a, didRenew: alreadyRenewed }
    const err = new Error("商汤小浣熊登录态已过期且无 refresh_token，请重新登录")
    err.signIn = "expired"
    throw err
  }
  let next
  try {
    next = await renewToken(a, save, { client, slotKey: opts.slotKey || "ra" + "ccoon", getAuth: opts.getAuth })
    if (__adoptedDiskV347 && __adoptedDiskV347.access) next = { ...base, ...__adoptedDiskV347 } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    // handed back what has ended: Raccoon has no newer one to give (#2827)
    if (isStale(next, 0)) {
      const err = new Error("商汤小浣熊登录已到期，小浣熊没有签发新 Token，无法自动续期，请重新登录")
      err.signIn = "expired"
      throw err
    }
  } catch (e) {
    // spent by someone else (another process of magpie's), who saved the
    // new one, or is saving it: that one is used. Expired only when the
    // store still holds the one turned away (plugins#1909).
    const again = opts.again ?? 0
    const now = e?.signIn === "expired" && opts.getAuth && again < 3 ? await storedNewer(opts.getAuth, a.refresh, auth.refresh, a.access, auth.access) /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */ : undefined
    if (!now) throw e
    const theirs = await currentAuth(client, now, false, { ...opts, again: again + 1 })
    return { a: theirs.a, didRenew: true }
  }
  // the same token back is no renewal: it is used to its end, and magpie
  // isn't told the sign-in was renewed (plugins#2827)
  return { a: next, didRenew: alreadyRenewed || next.access !== a.access }
}

// ---- Models catalog ---------------------------------------------------------

//
// The catalog is the account's own. Raccoon lists a paid account's models with
// a "-p" suffix on every id (`sn-qwen4-max-p`) and a free account's without one
// (`sn-kimi-k3-1-pro`), and a paid account is listed models a free one is not
// (`sn-qwen4-max`). magpie asks each account's list with that account's own
// sign-in (host.js: `ph.models(given, { auth: authCopy(k) })`) and tries the
// accounts that list a model first, so one account's list must never answer for
// another: a cache shared by every account gave the free account's bare ids to
// the paid ones, and the paid ones' `-p` ids to it, for as long as the entry
// was fresh.
const CATALOG_MAX_ACCOUNTS = 32
// catalogs keeps each account's list: `${base}\n${accountKey}` → { models, at }.
const catalogs = new Map()
// catalogPending is the read under way for a key, so two asks share one fetch.
const catalogPending = new Map()
// kinds are the spellings of catalog this host has read: "paid" for one that
// puts "-p" on its ids, "free" for one that does not. A model is listed once,
// without the suffix, only once both have been read: with one kind alone the
// vendor's own ids say everything, and nothing a user picked changes.
const kinds = new Set()
// kindsWait is how long a listing waits for the other kind to be read. The host
// asks every account side by side, so a second account's catalog lands within a
// moment of the first; the wait keeps a listing from depending on which was read
// first. A host with one kind alone waits it out, once a listing.
const kindsWait = { ms: 150 }

// accountKeyOf names the account a sign-in belongs to without keeping its
// token: the account's own id or uid when the record has one, else a digest of
// the access token (a record with neither, and a token renewed in between).
function accountKeyOf(a) {
  const id = String(a?.accountId ?? a?.uid ?? "").trim()
  if (id) return id
  const access = stripBearer(a?.access ?? "")
  return access ? createHash("sha256").update(access).digest("hex").slice(0, 16) : ""
}

const catalogKey = (base, accountKey) => `${base}\n${accountKey}`

function keepCatalog(key, models) {
  catalogs.delete(key)
  catalogs.set(key, { models, at: Date.now() })
  // the least recently read accounts go first when the map is full
  while (catalogs.size > CATALOG_MAX_ACCOUNTS) catalogs.delete(catalogs.keys().next().value)
  try { __thPersistCatalogModels(models) } catch {}
  try { __learnMaxTokensCatalog(models) } catch {}
}

// catalogOf is the account's own list as last read, or null when none was.
function catalogOf(accountKey) {
  return catalogs.get(catalogKey(llmBase(), accountKey))?.models ?? null
}

// outputsNamed remembers the models whose output limit the vendor's catalog
// names, as apart from the 64,000 a catalog that names none is given.
const outputsNamed = new WeakSet()

function numOf(v) {
  const n = typeof v === "number" ? v : typeof v === "string" && v.trim() ? Number(v.trim()) : NaN
  return Number.isFinite(n) && n >= 0 ? n : undefined
}

// ---- thinking levels --------------------------------------------------------
//
// The vendor does not take OpenAI's reasoning_effort: it takes a private field,
// raccoon_thinking_level, whose values are level_1 ... level_5 and whose valid set
// differs per model (a model may publish level_1/level_3/level_5 or
// level_1/level_2/level_4/level_5). The catalog publishes both in
// params.raccoon_thinking, so the levels are read from it rather than guessed.

// EFFORT_LEVEL is the level each effort name means, straight off the vendor's own
// labels: level_1 Minimal, level_2 Low, level_3 Medium, level_4 High, level_5 Max.
// A model that publishes all five gets a one-to-one mapping.
const EFFORT_NAMES = ["minimal", "low", "medium", "high", "max"]
const EFFORT_LEVEL = { minimal: 1, low: 2, medium: 3, high: 4, max: 5, xhigh: 5 }

function normalizeRaccoonThinking(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const levels = (Array.isArray(raw.display_levels) ? raw.display_levels : [])
    .map((l) => {
      const value = String(l?.value ?? l?.level ?? "").trim()
      const label = String(l?.label ?? "").trim()
      return value ? { value, label } : null
    })
    .filter(Boolean)
  const supported = raw.supported === true
  const canDisable = raw.can_disable === true
  const defaultLevel = String(raw.default_level ?? "").trim()
  if (!supported && !levels.length) return null
  return { supported, canDisable, defaultLevel, levels }
}

// levelNumber reads the N of level_N, so a model that skips a level still sorts.
function levelNumber(value) {
  const m = /^level[_-]?(\d+)$/i.exec(String(value ?? "").trim())
  return m ? Number(m[1]) : NaN
}

function levelsOf(thinking) {
  return [...(thinking?.levels ?? [])].sort(
    (a, b) => (levelNumber(a.value) || 0) - (levelNumber(b.value) || 0),
  )
}

// levelForEffort turns an effort name into one of the levels this model
// publishes, or null when the model publishes none. A model missing the level an
// effort names (qwen4 has level_1/3/5, not 2 or 4) takes the next level up; when
// it publishes nothing above, the highest it has.
function levelForEffort(effort, thinking) {
  if (!thinking || !levelsOf(thinking).length) return null
  const name = String(effort ?? "").trim().toLowerCase()
  if (!name) return null
  if (name === "off" || name === "none") return thinking.canDisable ? "off" : null
  const ordered = levelsOf(thinking)
  // the name itself may be a level ("level_3"), its number ("3"), or a label ("Medium")
  const byName = ordered.find(
    (l) =>
      l.value.toLowerCase() === name ||
      (l.label && l.label.toLowerCase() === name) ||
      levelNumber(l.value) === Number(name),
  )
  if (byName) return byName.value
  const target = EFFORT_LEVEL[name]
  if (target === undefined) return null
  const numbers = ordered.map((l) => levelNumber(l.value))
  if (numbers.every((n) => Number.isFinite(n))) {
    const above = ordered.find((l) => levelNumber(l.value) >= target)
    if (above) return above.value
    return ordered[ordered.length - 1].value
  }
  // levels that are not level_N: fall back to their place in the sorted list
  const index = Math.round(((ordered.length - 1) * (target - 1)) / 4)
  return ordered[index]?.value ?? null
}

// objectParams gives every Chat Completions function tool whose parameters
// schema says no type the type a tool's arguments always have, an object, and
// an empty properties map when it has none. SenseTime answers a tool with
// `"parameters": {}` (what dsh sends for list_agents) with 400 "tools.N.
// function.parameters must be a JSON Schema of type object" (plugins#2768),
// so one argument-less tool fails the whole turn. A schema that names a type
// goes as given, and nothing below the root is touched. Returns whether the
// body changed.
function objectParams(body) {
  if (!body || typeof body !== "object" || !Array.isArray(body.tools)) return false
  let changed = false
  for (const tool of body.tools) {
    const fn = tool && typeof tool === "object" ? tool.function : null
    const p = fn && typeof fn === "object" ? fn.parameters : undefined
    if (!p || typeof p !== "object" || Array.isArray(p) || "type" in p) continue
    fn.parameters = { type: "object", ...p, ...(p.properties ? {} : { properties: {} }) }
    changed = true
  }
  return changed
}

// applyThinkingLevel rewrites a request body for the vendor: the level is set for
// the effort asked for, and the effort name never goes out — the vendor reads it
// as a different knob and thinks measurably less when it sees one, so once the
// model's levels are known the field is dropped even when no level matches.
// Returns null when there is nothing to change.
// raccoon vendor default thinking passthrough v1 (local patch)
function applyThinkingLevel(bodyText, thinking) {
  if (typeof bodyText !== "string" || !bodyText.trim()) return null
  let body
  try { body = JSON.parse(bodyText) } catch { return null }
  if (!body || typeof body !== "object" || Array.isArray(body)) return null
  const eff = body.reasoning_effort
  const hasEff = (typeof eff === "string" && eff.trim().length > 0) || typeof eff === "number"
  const level = hasEff && thinking ? levelForEffort(eff, thinking) : null
  let changed = false
  if (level && level !== "off") {
    if (body.raccoon_thinking_level !== level) { body.raccoon_thinking_level = level; changed = true }
  } else if ("raccoon_thinking_level" in body) {
    delete body.raccoon_thinking_level
    changed = true
  }
  if ("reasoning_effort" in body) { delete body.reasoning_effort; changed = true }
  return changed ? JSON.stringify(body) : null
}

// variantsFor is the level picker a client reads: an effort name, or off, mapped
// to the field the vendor wants.
function variantsFor(thinking) {
  if (!thinking || !levelsOf(thinking).length) return {}
  const out = {}
  if (thinking.canDisable) out.off = {}
  for (const name of EFFORT_NAMES) {
    const level = levelForEffort(name, thinking)
    if (level && level !== "off") out[name] = { raccoon_thinking_level: level }
  }
  return out
}

// thinkingOf finds a model's levels in the cached catalog. Three spellings of the
// same model have to meet: the id the catalog carries (which some builds suffix
// with "-p"), the bare id a client asks for, and the id the gateway prefixes with
// its provider.
function thinkingOf(modelId, models) {
  const id = String(modelId ?? "").trim()
  if (!id) return null
  const bare = id.includes("/") ? id.slice(id.lastIndexOf("/") + 1) : id
  const norm = (s) => String(s ?? "").trim().toLowerCase().replace(/-p$/, "")
  const wanted = norm(bare)
  if (!wanted) return null
  const hit = (models ?? []).find((m) => norm(m.id) === wanted)
  return hit?.thinking ?? null
}

// modelFor names the model an account's own catalog gives a request: the id as
// asked when the account lists it, the account's own spelling of it when it
// lists the other one (a paid account's "-p" id for a bare one, a free
// account's bare id for a "-p" one), and null when it lists neither. A
// gateway's provider prefix (`raccoon/…`) is not part of a vendor's id.
function modelFor(requestedModel, models) {
  const asked = String(requestedModel ?? "").trim()
  if (!asked) return null
  const bare = asked.includes("/") ? asked.slice(asked.lastIndexOf("/") + 1) : asked
  const ids = new Set((models ?? []).map((m) => String(m?.id ?? "")))
  if (ids.has(bare)) return asked
  const other = bare.endsWith("-p") ? bare.slice(0, -2) : `${bare}-p`
  return ids.has(other) ? other : null
}

// capOutput lowers a request's output limit to what the model takes. Raccoon
// refuses a chat whose `max_completion_tokens` is above the model's own
// `params.max_tokens` ("model[MiniMax-M4] does not support max tokens > 262144
// (2013)", measured; `max_tokens` is not checked, 4,194,304 was served), and an
// agent that asks for the window it was told — a routing group's 1M, pi-ai's 4M
// default — is then refused outright, with no other member tried. Only a limit
// the catalog names caps: the 64,000 a catalog that names none is given is a
// guess, and a guess never shortens a request. Returns true when the body changed.
function capOutput(body, model) {
  const limit = model?.output
  if (!body || typeof body !== "object" || !outputsNamed.has(model) || !Number.isFinite(limit) || limit <= 0) return false
  let changed = false
  for (const field of ["max_tokens", "max_completion_tokens"]) {
    if (typeof body[field] === "number" && body[field] > limit) {
      body[field] = limit
      changed = true
    }
  }
  return changed
}

// unservedAnswer says an account does not serve a model, in the words magpie
// reads as the model's own refusal (provider.ModelUnserved): a 403 or 404 that
// names the model, with nothing of a quota, a balance or a rate limit, fails the
// request over to the provider's next account and leaves the sign-in alone. A
// 401 for a model marked every account as needing a new sign-in (plugins#468).
function unservedAnswer(requestedModel, signInState) {
  const named = String(requestedModel ?? "").slice(0, 120)
  return new Response(
    JSON.stringify({
      error: {
        message: `商汤小浣熊: this account does not serve model ${named} (model_not_found)`,
        type: "invalid_request_error",
        code: "model_not_found",
        param: "model",
      },
    }),
    { status: 404, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": signInState } },
  )
}

function parseCatalog(payload) {
  const data = payload?.data && typeof payload.data === "object" ? payload.data : payload
  const categories = Array.isArray(data?.categories) ? data.categories : []
  const seen = new Set()
  const out = []
  for (const cat of categories) {
    for (const entry of Array.isArray(cat?.models) ? cat.models : []) {
      const id = String(entry?.name || entry?.model_name || "").trim()
      if (!id || seen.has(id)) continue
      seen.add(id)
      const codename = String(entry?.description ?? "").trim()
      const displayName = String(entry?.display_name ?? "").trim() || (codename && codename.length <= 64 ? codename : id)
      const tags = (Array.isArray(entry?.tags) ? entry.tags : []).map((t) => String(t ?? "").trim().toLowerCase()).filter(Boolean)
      const images = tags.some((t) => t === "vision" || t === "image" || t === "image-understanding")
      const context = Math.floor(numOf(entry?.context_window ?? entry?.contextWindow ?? entry?.params?.context_window ?? entry?.params?.contextWindow) || 200_000)
      const listedOutput = numOf(entry?.max_tokens ?? entry?.maxTokens ?? entry?.params?.max_tokens ?? entry?.params?.maxTokens)
      const output = Math.floor(listedOutput || 64_000)
      const baseRate = numOf(entry?.billing_multiplier)
      const effRate = numOf(entry?.billing_effective_multiplier)
      const rate = effRate ?? baseRate
      const free = rate === 0
      const rateWas = baseRate !== undefined && effRate !== undefined && effRate < baseRate ? baseRate : undefined
      // The catalog already says whether a model thinks and at which levels;
      // claiming thinking for every model is what #598 opened about. A catalog
      // that names no raccoon_thinking at all keeps the old claim, so nothing
      // regresses before the vendor serves the field.
      const rawThinking = entry?.params?.raccoon_thinking
      const thinking = normalizeRaccoonThinking(rawThinking)
      const declaresThinking = !!rawThinking && typeof rawThinking === "object" && !Array.isArray(rawThinking)
      const model = {
        id,
        name: displayName,
        context,
        output,
        images,
        reasoning: declaresThinking ? thinking?.supported === true : true,
        ...(thinking ? { thinking } : {}),
        free,
        ...(rate !== undefined ? { rate } : {}),
        ...(rateWas !== undefined ? { rateWas } : {}),
      }
      if (Number.isFinite(listedOutput)) outputsNamed.add(model)
      out.push(model)
    }
  }
  if (!seen.has("raccoon-chat-ml-5-5")) {
    out.push({ id: "raccoon-chat-ml-5-5", name: "Raccoon Chat (默认)", context: 180_000, output: 80_000, images: false, reasoning: true, rate: 1, free: false })
  }
  return out
}

// Raccoon refuses the model service itself with code 200114, HTTP 403
// "当前请求无权访问模型服务": on 2026-12-23 six accounts and Raccoon's own
// desktop client stopped getting a catalog while the balance, the sign-in and
// the account's other routes all answered 200 (plugins#2917). It is not the
// 429 family (200108 a rate limit, 200109 a restriction), so no account is
// rested for it: the read is told apart from a broken answer and the vendor's
// own words are kept.
const NO_SERVICE_CODE = 200114

// catalogSaid is the refusal last logged, so a listing refreshed every few
// minutes doesn't repeat one line each time (plugins#2917).
let catalogSaid = ""

// refusedCatalog is the error for an answer that is no catalog: Raccoon's
// 200114 and its words when it declined to serve the model list, the status
// alone for any other. The list is what a user takes for the plugin working,
// so the message says which side refused.
async function refusedCatalog(res) {
  let text = ""
  try {
    text = await res.clone().text()
  } catch {}
  let payload = null
  try {
    payload = JSON.parse(text)
  } catch {}
  const code = [payload?.code, payload?.error?.code].find((c) => c != null && String(c).trim() === String(NO_SERVICE_CODE))
  if (code != null) {
    const said = vendorErrorText(payload, "当前请求无权访问模型服务")
    return new Error(`HTTP ${res.status} [${NO_SERVICE_CODE}] 上游拒绝模型服务：${said}`)
  }
  return new Error(`HTTP ${res.status}`)
}

async function fetchLiveModels(token, accountKey = "", { refresh = false } = {}) {
  const base = llmBase()
  const key = catalogKey(base, accountKey)
  const kept = catalogs.get(key)
  if (!refresh && kept && Date.now() - kept.at < CATALOG_TTL_MS) {
    noteKind(kept.models)
    return kept.models
  }
  const running = catalogPending.get(key)
  if (running) return running
  const read = (async () => { // model_catalog per-token cooldown key
    const __catSubV32 = (() => { try { return String(decodeJwtClaims(token)?.sub || "") } catch { return "" } })()
    const __catTokKeyV341 = (__catSubV32 || "tok") + "|" + String(token || "").slice(-16)
    const __catTkMapV341 = globalThis.__raccoonCatTokCoolV341 || (globalThis.__raccoonCatTokCoolV341 = new Map())
    try { const __nowC = Date.now(); for (const [__k, __v] of __catTkMapV341) { if (Number(__v) <= __nowC) __catTkMapV341.delete(__k) } while (__catTkMapV341.size > 512) { __catTkMapV341.delete(__catTkMapV341.keys().next().value) } } catch {} // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
    if (!refresh && Number(__catTkMapV341.get(__catTokKeyV341) || 0) > Date.now()) {
      throw new Error("model_catalog temporarily paused after upstream refusal (local cooldown)")
    }
    const headers = officialControlHeaders(token, { Accept: "application/json" })
    const res = await fetch(`${base}/model_catalog`, {
      headers,
      signal: AbortSignal.timeout(10_000), ...(process.versions.bun && __raccoonAllDirectV5() ? { proxy: "" } : {}), /* raccoon antirisk v3.4.4 final seal (local patch) */
    })
    if (!res.ok) {
      try { const __stC = res.status; if (__stC !== 429 && __stC < 500) { const __cdC = 2 * 60e3; __catTkMapV341.set(__catTokKeyV341, Date.now() + __cdC) } /* raccoon antirisk v3.4.4 final seal (local patch) */ } catch {} // cat cooldown set per token // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
      const refused = await refusedCatalog(res)
      if (refused.message !== catalogSaid) {
        catalogSaid = refused.message
        console.warn(`raccoon: the account's model list was refused (${refused.message}); serving the built-in list until it reads`)
      }
      throw refused
    }
    const payload = await res.json()
    const models = parseCatalog(payload)
    if (!models.length) throw new Error("empty catalog")
    catalogSaid = ""
    noteKind(models)
    try { __catTkMapV341.delete(__catTokKeyV341) } catch {}
    keepCatalog(key, models)
    return models
  })()
  catalogPending.set(key, read)
  try {
    return await read
  } finally {
    if (catalogPending.get(key) === read) catalogPending.delete(key)
  }
}

// noteKind records which spelling of catalog models is: the kind this host has
// now read.
function noteKind(models) {
  kinds.add((models ?? []).some((m) => /-p$/.test(String(m?.id ?? ""))) ? "paid" : "free")
}

// settled says whether both kinds have been read, waiting kindsWait.ms for the
// other one when only one has been: a listing that has read one kind alone keeps
// the vendor's ids, so it must not answer before the account asked beside it has
// had its moment to be read.
async function settled() {
  const until = Date.now() + kindsWait.ms
  while (kinds.size < 2 && Date.now() < until) await new Promise((r) => setTimeout(r, 10))
  return kinds.size >= 2
}

// warmCatalog reads the catalog for a chat request that arrives before any model
// listing. It waits at most WARM_WAIT_MS, and a read that failed is not tried
// again for WARM_RETRY_MS, so a slow or failing catalog never holds every
// request up for fetchLiveModels' 10s.
const WARM_WAIT_MS = 2_000
const WARM_RETRY_MS = 60_000
// catalogWarm keeps, per account, the read a chat is waiting for and when a read
// that failed may be tried again.
const catalogWarm = new Map()

async function warmCatalog(token, accountKey = "") {
  const key = catalogKey(llmBase(), accountKey)
  if (catalogs.has(key)) return
  let w = catalogWarm.get(key)
  if (!w) {
    w = { retryAt: 0, pending: null }
    catalogWarm.set(key, w)
    while (catalogWarm.size > CATALOG_MAX_ACCOUNTS) catalogWarm.delete(catalogWarm.keys().next().value)
  }
  if (!w.pending) {
    if (Date.now() < w.retryAt) return
    w.pending = fetchLiveModels(token, accountKey)
      .catch(() => {
        w.retryAt = Date.now() + WARM_RETRY_MS
      })
      .finally(() => {
        w.pending = null
      })
  }
  let timer
  await Promise.race([w.pending, new Promise((r) => (timer = setTimeout(r, WARM_WAIT_MS)))])
  clearTimeout(timer)
}

// fellBack marks a list that isn't the account's own: magpie's plugin host
// reads Symbol.for("magpie.fellBack"), and never routes by such a list as
// if it were the account's plan (bitssly on X: a paid account left out of
// sn-kimi-k3-1-pro, which the defaults lack).
function fellBack(models) {
  return Object.assign({ ...(models ?? {}) }, { [Symbol.for("magpie.fellBack")]: true })
}

function configModels() {
  return Object.fromEntries(
    FALLBACK_MODELS.map((m) => [
      m.id,
      {
        name: m.name,
        limit: { context: (m.context ?? 0) >= 500000 ? 480000 : m.context, output: m.output }, // raccoon context reserve 480k
        tool_call: true,
        reasoning: !!m.reasoning,
        attachment: !!m.images,
        modalities: { input: m.images ? ["text", "image"] : ["text"], output: ["text"] },
        free: !!m.free,
        ...(m.rate !== undefined ? { rate: m.rate } : {}),
        ...(m.rateWas !== undefined ? { rateWas: m.rateWas } : {}),
      },
    ]),
  )
}

function runtimeModel(provider, m) {
  return {
    id: m.id,
    providerID: provider.id,
    name: m.name,
    api: { id: m.id, url: llmBase(), npm: NPM },
    status: "active",
    headers: {},
    options: {},
    cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
    limit: { context: (m.context ?? 0) >= 500000 ? 480000 : (m.context ?? 0), output: m.output ?? 0 },
    capabilities: {
      temperature: true,
      reasoning: !!m.reasoning,
      attachment: !!m.images,
      toolcall: true,
      input: { text: true, image: !!m.images, audio: false, video: false, pdf: false },
      output: { text: true, image: false, audio: false, video: false, pdf: false },
      interleaved: false,
    },
    release_date: "",
    variants: variantsFor(m.thinking),
    free: !!m.free,
    ...(m.rate !== undefined ? { rate: m.rate } : {}),
    ...(m.rateWas !== undefined ? { rateWas: m.rateWas } : {}),
  }
}

// listedModels is an account's catalog as magpie lists it.
//
// With both kinds of account on this host (mixed), each model is listed once,
// under the id without the "-p" a paid account's catalog puts on every model.
// Raccoon gives a paid account `sn-kimi-k3-1-pro-p` and a free one
// `sn-kimi-k3-1-pro`; listed as the vendor spells them, one model is two in
// every picker, and a routing group has to be told which accounts may serve
// which. A request goes out as the serving account's own catalog spells it
// (modelFor), and a model only a paid account is given is listed by that
// account alone. Each model says it was listed by `<id>-p` before (`former`):
// a pick, a group member, a fallback or an agent's setting naming that id stays
// this model's, and the request reaches the loader under it. The host takes a
// model's entry from the first account that lists it, so an account whose own
// catalog never carried the `-p` says it too; an id no account lists is one no
// picker offers.
//
// With one kind alone, the vendor's ids are listed as they are: they say
// everything already, and nothing a user picked changes. A paid account's model
// then says the id without the suffix was its model's (`former`), the id a host
// that comes to hold both kinds lists it under. An account whose catalog carries
// both spellings of one model keeps the first of each kind.
function listedModels(provider, models, mixed) {
  const out = {}
  for (const m of models ?? []) {
    const vendorId = String(m?.id ?? "")
    const id = vendorId.replace(/-p$/, "")
    if (!id) continue
    if (mixed) {
      if (out[id]) continue
      out[id] = { ...runtimeModel(provider, { ...m, id }), former: [`${id}-p`] }
    } else {
      if (out[vendorId]) continue
      out[vendorId] = { ...runtimeModel(provider, m), ...(vendorId !== id ? { former: [id] } : {}) }
    }
  }
  return out
}

// ---- An account Raccoon restricted ------------------------------------------
//
// Raccoon answers a chat on an account its risk control flagged with code
// 200109, HTTP 429: "检测到异常调用或非官方客户端访问，账号已临时限制使用，限制将
// 在几小时后自动解除，期间不支持提前恢复" (plugins#1839). The account is out
// for "a few hours" and can't be let back sooner. Passed on bare, the 429
// named no time, so it read as a rate limit: the account was asked again a
// minute later, then every few minutes, each ask refused, and each one more
// "abnormal call" on an account already flagged for them.
//
// Answered instead as a 429 that says when it is back: resets_at (unix
// seconds) in the error, which magpie believes for hours (a Retry-After
// alone it holds to an hour), and Retry-After, for OpenCode and any agent
// that waits on it. Three hours: "几小时" is more than one or two, and with no
// early recovery a rest that ends too soon only adds refused asks; one more
// ask every three hours costs the account little, and magpie's Routing page
// lifts a rest at once for a user who knows it is back.
const RESTRICTED_CODE = 200109
const RESTRICTED_REST_S = 3 * 60 * 60

// restrictedSaid says a refusal's body is Raccoon's 200109: as its code, at
// the top or under error, or written in its words ("… [200109]").
function restrictedSaid(payload, text) {
  if ([payload?.code, payload?.error?.code].some((c) => c != null && String(c).trim() === String(RESTRICTED_CODE))) return true
  return text.includes(`[${RESTRICTED_CODE}]`)
}

// restrictedAnswer is the answer for res when it is Raccoon's 429 with code
// 200109, and null for any other answer, which goes on as it came. Only a
// 429's body is read here: it is the status the restriction comes with,
// and any other answer, a stream above all, is left unread.
async function restrictedAnswer(res, signInState, secret) {
  if (res.status !== 429) return null
  let text = ""
  try {
    text = await res.clone().text()
  } catch {
    return null
  }
  let payload = null
  try {
    payload = JSON.parse(text)
  } catch {}
  if (!restrictedSaid(payload, text)) return null
  res.body?.cancel().catch(() => {})
  const fromJson = vendorErrorText(payload, "")
  const said = (fromJson ? maskSaid(fromJson, secret) : replySaid(text, secret)) || "商汤小浣熊已临时限制这个账号"
  const message = `${said}${said.includes(String(RESTRICTED_CODE)) ? "" : ` [${RESTRICTED_CODE}]`}（这个账号暂停使用 3 小时）`
  const resetsAt = Math.ceil(Date.now() / 1000) + RESTRICTED_REST_S
  return new Response(
    JSON.stringify({ error: { message, type: "raccoon_restricted", code: RESTRICTED_CODE, resets_at: resetsAt } }),
    {
      status: 429,
      headers: {
        "Content-Type": "application/json",
        "Retry-After": String(RESTRICTED_REST_S),
        "X-Magpie-Sign-In": signInState,
      },
    },
  )
}

// ---- Credits short -----------------------------------------------------------
//
// CREDITS_CODE is Raccoon's 1000007 ("积分余额不足，请充值后重试"): the account's
// credits do not cover the request. It is the vendor's own code for a short
// balance, and it says nothing about the sign-in: the account is neither
// signed out nor banned (plugins#2792).
//
// The catalog may call the model free (billing_effective_multiplier 0, a
// promo), and the vendor refuses it all the same on an account whose balance
// is short: the reporter was refused on sn-sensenova-6-9-flash, a model the
// catalog marks free, with 85 credits on the account. So the refusal is about
// the balance, not about what the model costs.
const CREDITS_CODE = 1000007

// creditsSaid says a refusal's body is Raccoon's 1000007: as its code, at the
// top or under error, or written in its words ("… [1000007]").
function creditsSaid(payload, text) {
  if ([payload?.code, payload?.error?.code].some((c) => c != null && String(c).trim() === String(CREDITS_CODE))) return true
  return text.includes(`[${CREDITS_CODE}]`)
}

// creditsAnswer is the answer for res when Raccoon's 400 carries code
// 1000007, and null for any other answer, which goes on as it came. Only a
// 400's body is read here: it is the status the refusal comes with, and any
// other answer, a stream above all, is left unread.
//
// Raccoon's own words are kept, and the plugin's are added beside them: the
// account's credits are short, and a model the catalog marks free may be
// refused as well unless the account holds a balance (plugins#2792). A user
// on a free model is told what the refusal means instead of reading a bare
// "insufficient credits". The sign-in is left alone.
async function creditsAnswer(res, signInState, secret) {
  if (res.status !== 400) return null
  let text = ""
  try {
    text = await res.clone().text()
  } catch {
    return null
  }
  let payload = null
  try {
    payload = JSON.parse(text)
  } catch {}
  if (!creditsSaid(payload, text)) return null
  res.body?.cancel().catch(() => {})
  const fromJson = vendorErrorText(payload, "")
  const said = (fromJson ? maskSaid(fromJson, secret) : replySaid(text, secret)) || "积分余额不足，请充值后重试"
  const message = `${said}${said.includes(String(CREDITS_CODE)) ? "" : ` [${CREDITS_CODE}]`}（这个账号的积分不够这次请求；目录里标为限免（免费）的模型，也可能需要账户里有余额才会放行）`
  return new Response(
    JSON.stringify({ error: { message, type: "insufficient_quota", code: CREDITS_CODE } }),
    {
      status: 400,
      headers: {
        "Content-Type": "application/json",
        "X-Magpie-Sign-In": signInState,
      },
    },
  )
}

// ---- SSE model rewrite ------------------------------------------------------

function rewriteSseModel(res, requestedModel, signInHeader) {
  const headers = new Headers(res.headers)
  headers.set("X-Magpie-Sign-In", signInHeader)
  if (!requestedModel || !res.body) {
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers })
  }
  const ct = (headers.get("content-type") || "").toLowerCase()
  if (ct.includes("application/json")) {
    return (async () => {
      const text = await res.text()
      try {
        const obj = JSON.parse(text)
        if (obj && typeof obj === "object" && "model" in obj) {
          obj.model = requestedModel
          headers.delete("content-length")
          return new Response(JSON.stringify(obj), { status: res.status, statusText: res.statusText, headers })
        }
      } catch {}
      return new Response(text, { status: res.status, statusText: res.statusText, headers })
    })()
  }
  if (!ct.includes("text/event-stream")) {
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers })
  }
  const dec = new TextDecoder()
  const enc = new TextEncoder()
  let buf = ""
  const rewriteLine = (line) => {
    if (!line.startsWith("data:")) return line
    const dataStr = line.slice(5).trim()
    if (!dataStr || dataStr === "[DONE]") return line
    try {
      const obj = JSON.parse(dataStr)
      if (obj && typeof obj === "object" && "model" in obj && obj.model !== requestedModel) {
        obj.model = requestedModel
        return "data: " + JSON.stringify(obj)
      }
    } catch {}
    return line
  }
  const stream = res.body.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        buf += dec.decode(chunk, { stream: true })
        const lines = buf.split(/\r?\n/)
        buf = lines.pop() ?? ""
        if (lines.length) {
          controller.enqueue(enc.encode(lines.map(rewriteLine).join("\n") + "\n"))
        }
      },
      flush(controller) {
        buf += dec.decode()
        if (buf) controller.enqueue(enc.encode(rewriteLine(buf.replace(/\r$/, ""))))
      },
    }),
  )
  headers.delete("content-length")
  return new Response(stream, { status: res.status, statusText: res.statusText, headers })
}

// ---- Usage, Check-in & Onboarding -------------------------------------------

async function apiGetJson(path, token, extraHeaders = {}, method = "GET", proxyUrl = undefined) { // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch) /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const __pxEffV347 = proxyUrl === "__DIRECT__" ? "" : (proxyUrl === undefined ? "" : proxyUrl)
  const __apiInitV347 = {
    method,
    headers: officialControlHeaders(token, { Accept: "application/json", ...(String(method).toUpperCase() !== "GET" ? { "content-type": "application/json" } : {}), ...extraHeaders }),
    signal: AbortSignal.timeout(20_000),
  }
  let res = await __v347FetchAuto(`${mainOrigin()}${path}`, __pxEffV347, __apiInitV347)
  let text = await res.text()
  let payload = {}
  try { payload = JSON.parse(text) ?? {} } catch {}
  if (Number(payload?.code) === 200901 && __v347IsIamToken(token)) {
    if (await __v347EnsureIamConfirm(token, __pxEffV347)) {
      res = await __v347FetchAuto(`${mainOrigin()}${path}`, __pxEffV347, __apiInitV347)
      text = await res.text()
      try { payload = JSON.parse(text) ?? {} } catch { payload = {} }
    }
  }
  if (res.status === 401 || Number(payload?.code) === 200003) {
    const err = new Error(vendorSaid(payload, "登录态已过期", text, stripBearer(token)))
    err.status = 401
    err.signIn = "expired"
    throw err
  }
  if (Number(payload?.code) === 200009) {
    const errD = new Error(vendorSaid(payload, "账号已被封禁", text, stripBearer(token)))
    errD.status = 403
    errD.signIn = "expired"
    errD.disabled = true
    throw errD
  }
  if (!res.ok) { const __errJ = new Error(vendorSaid(payload, `HTTP ${res.status}`, text, stripBearer(token))); __errJ.status = res.status; throw __errJ }
  if (typeof payload?.code === "number" && payload.code !== 0) {
    const err = new Error(vendorErrorText(payload, `code=${payload.code}`))
    if (payload.code === 200003 || payload.code === 200001) { err.status = 401; err.signIn = "expired" }
    throw err
  }
  return payload?.data ?? payload
}

function beijingTodayKey(nowMs = Date.now()) {
  return new Date(nowMs + 8 * 3600_000).toISOString().slice(0, 10)
}

async function claimDesktopOnboardingGrant(token, proxyUrl = undefined) { // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch)
  try {
    const d = await apiGetJson("/api/web/desktop/v1/login/points/grant", token, { ...desktopHeaders(), "Content-Type": "application/json", "X-Raccoon-Language": "zh" }, "POST", proxyUrl) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
    if (d?.granted === true) {
      const pts = Number(d?.popup?.points)
      return { points: Number.isFinite(pts) && pts > 0 ? Math.floor(pts) : 3000, settled: true }
    }
    if (d?.granted === false) {
      return { points: 0, settled: true }
    }
  } catch {}
  return { points: 0, settled: false }
}

// BILLS_V2_LIMIT and BILLS_V2_PAGES bound a read of /points/v2/bills: a page
// of 100 rows (v1's cap), and at most 5 pages (500 grants, over a year of
// daily grants). A read cut off there is marked full, as v1's one page was.
const BILLS_V2_LIMIT = 100
const BILLS_V2_PAGES = 5

// incomeBillsV2 is the account's income bills from /points/v2/bills, the
// endpoint the vendor's desktop client reads them from: paging.limit, type
// and cursor in, items and next_cursor out, read page by page until no
// next_cursor comes back. /points/v1/bills answers 403 to every oauth
// sign-in (plugins #1833: 42 of 42, with or without a device id or the
// desktop headers) while v2 lists the same day's daily_grant. A cursor that
// comes back a second time (the vendor ignoring it) or a read cut off at
// BILLS_V2_PAGES is marked full: what it lists may leave grants out.
async function incomeBillsV2(token) {
  const items = []
  const keys = new Set()
  const cursors = new Set()
  let cursor = ""
  for (let page = 0; page < BILLS_V2_PAGES; page++) {
    const q = new URLSearchParams({ type: "income", "paging.limit": String(BILLS_V2_LIMIT) })
    if (cursor) q.set("cursor", cursor)
    const d = await apiGetJson(`/api/web/points/v2/bills?${q}`, token)
    if (!Array.isArray(d?.items)) throw new Error("v2 积分账单没有 items")
    for (const item of d.items) {
      const k = billKey(item)
      if (keys.has(k)) continue
      keys.add(k)
      items.push(item)
    }
    const next = d.next_cursor ?? d.paging?.next_cursor
    const nextCursor = next == null ? "" : String(next)
    if (!nextCursor || d.items.length === 0) return { items, full: false }
    if (cursors.has(nextCursor)) return { items, full: true }
    cursors.add(nextCursor)
    cursor = nextCursor
  }
  return { items, full: true }
}

// allBills is the account's grant (income) bills, from /points/v2/bills
// first (incomeBillsV2). v1 stays behind it for a sign-in v2 refuses: on v1
// the endpoint caps a page at 100 rows and ignores paging.offset; on a busy
// account the newest rows are all spends, so the grants a balance is made
// of fall out of view and the Credits window disappears. "type=income" asks
// the vendor for grants only (daily/reward/topup), which is what the window
// is built from. A vendor that refuses the filter keeps the old paged read.
// A v1 page that comes back full may have left grants out (offset is
// ignored, so there is no next page to read), so it is marked full: what it
// lists is then a floor, not every grant (plugins #1807).
// An expired sign-in is said at once; when every read fails, the error is
// v2's, the endpoint the vendor's own client reads.
// raccoon antirisk v3.2.1 header merge seal + bills/catalog guard (local patch) bills cache & storm guard
function __rSrBillsCacheV321() {
  return globalThis.__raccoonBillsCacheV321 || (globalThis.__raccoonBillsCacheV321 = new Map())
}
async function allBills(token, fresh = false) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  const key = String(token || "").slice(-24)
  const store = __rSrBillsCacheV321()
  const ent = store.get(key)
  const now = Date.now()
  if (!fresh && ent?.ok && now - ent.at < 30 * 60e3) return ent.val
  if (!fresh && ent?.badUntil && now < ent.badUntil) { if (ent?.ok && ent.val) return ent.val; throw new Error("积分账单查询暂时冷却中（保护账号避免连续重试）") } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  try {
    const val = await __allBillsRawV321(token)
    store.set(key, { at: now, ok: true, val })
    return val
  } catch (e) {
    if (e?.status === 401 || e?.signIn === "expired") throw e
    store.set(key, { ...(ent?.ok ? { ok: true, val: ent.val, at: ent.at } : {}), badUntil: now + 5 * 60e3 }) /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    throw e
  }
}
async function __allBillsRawV321(token) { // raccoon antirisk v3.3 final root seal (local patch): at most 1 upstream call per bills read; failure goes straight to cache cooldown
  const d = await apiGetJson(`/api/web/points/v2/bills?type=income&paging.limit=100`, token)
  if (!Array.isArray(d?.items)) throw new Error("bills v2 missing items")
  return { ...d, items: d.items.slice(0, 100), full: d.items.length >= 100 }
}


// availablePoints is the account's balance. /points/v1/balance answers 403,
// to the vendor's own web page too (plugins #520), so a failure there reads
// the same number from /office/v3/setting_info. Balance stays first while it may come back:
// setting_info is the call the clients make on opening, and it can hand out
// the day's credits. An expired sign-in is said as such, not read again.
async function availablePoints(token) { // raccoon antirisk v3.4 official parity root seal (local patch)
  const __ptsCacheV33 = globalThis.__raccoonPtsCacheV33 || (globalThis.__raccoonPtsCacheV33 = new Map())
  const __ptsBadV34 = globalThis.__raccoonPtsBadV34 || (globalThis.__raccoonPtsBadV34 = new Map())
  const __pckV33 = String(token || "").slice(-24)
  const __pcNowV33 = Date.now()
  const __pcHitV33 = __ptsCacheV33.get(__pckV33)
  if (__pcHitV33 && __pcHitV33.until > __pcNowV33) return __pcHitV33.val
  if (Number(__ptsBadV34.get(__pckV33) || 0) > __pcNowV33) {
    if (__pcHitV33) return __pcHitV33.val
    const err = new Error("setting_info temporarily cooled after refusal"); err.cooled = true; throw err
  }
  try {
    const info = await apiGetJson("/api/web/office/v3/setting_info", token)
    const n = Number(info?.available_points)
    if (Number.isFinite(n)) {
      const v = { avail: Math.floor(n), daily: null }
      __ptsCacheV33.set(__pckV33, { val: v, until: __pcNowV33 + 5 * 60e3 })
      __ptsBadV34.delete(__pckV33)
      return v
    }
    throw new Error("setting_info has no available_points")
  } catch (e) {
    if (e?.signIn === "expired" || Number(e?.status) === 401) { __ptsBadV34.set(__pckV33, __pcNowV33 + 30 * 60e3); throw e }
    if (Number(e?.status) === 403 || Number(e?.status) === 400) {
      __ptsBadV34.set(__pckV33, __pcNowV33 + 10 * 60e3)
      if (__pcHitV33) return __pcHitV33.val
      throw e
    }
    // Network / 5xx only: one gentle fallback to points/balance, also negative-cached on failure
    try {
      const points = await apiGetJson("/api/web/points/v1/balance", token)
      const n = Number(points?.available_points)
      if (Number.isFinite(n)) {
        const v = { avail: Math.floor(n), daily: Number.isFinite(Number(points?.daily_points)) ? Math.floor(Number(points.daily_points)) : null }
        __ptsCacheV33.set(__pckV33, { val: v, until: __pcNowV33 + 5 * 60e3 })
        return v
      }
    } catch (e2) { if (e2?.signIn === "expired") throw e2 }
    __ptsBadV34.set(__pckV33, __pcNowV33 + 10 * 60e3)
    if (__pcHitV33) return __pcHitV33.val
    throw e
  }
}
// topBalance holds, per account and per set of grants, the highest balance
// a read has seen. A balance over every listed grant (plugins #936) has no
// grant total to measure spending against, so the window's total is that
// highest balance and what was spent since is what it has gone down by
// (plugins #1030: 9,965 then 9,964 read 0 / 9,965 then 0 / 9,964). A new
// or expired grant changes the set and starts it again. It is kept on disk
// too (plugins #1182: what was spent read 0 again after every restart), one
// entry per account, so a restarted host goes on from the same top.
const topBalance = new Map()

const topBalanceFile = () =>
  process.env.RACCOON_TOP_BALANCE_FILE ||
  join(process.env.MAGPIE_CONFIG_DIR || join(homedir(), ".config", "magpie"), "raccoon-top-balance.json")

function readTops() {
  try {
    const raw = JSON.parse(readFileSync(topBalanceFile(), "utf8"))
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  } catch {
    return {}
  }
}

// savedTop is the top a past host saw for this account and set of grants,
// or 0 when it saw none (or the file can't be read).
function savedTop(account, grants) {
  const e = readTops()[account]
  const n = Number(e?.top)
  return e?.grants === grants && Number.isFinite(n) && n > 0 ? n : 0
}

// saveTop writes through a temp file and a rename, so a host reading it
// mid-write never sees half of it. A failed write keeps the memory copy.
function saveTop(account, grants, top) {
  try {
    const file = topBalanceFile()
    const all = readTops()
    if (all[account]?.grants === grants && all[account]?.top === top) return
    all[account] = { grants, top }
    mkdirSync(dirname(file), { recursive: true })
    const tmp = `${file}.${process.pid}.tmp`
    writeFileSync(tmp, JSON.stringify(all))
    renameSync(tmp, file)
  } catch {}
}

// The daily pool: 300 credits granted per day, each slice lasting 7 days, so
// the ceiling the vendor's own rule implies is 2,100. The pool's limit is the
// unexpired daily grants the bills list (dailyPoolLimit); this ceiling is only
// what it falls back to when the bills can't say. The remaining side always
// comes from the vendor's daily_points, never from this arithmetic.
const DAILY_POOL_CAP = 2100

// dailyPoolLimit is what the daily pool holds when nothing of it is spent:
// the face value of its unexpired daily grants. On a day whose grant isn't
// claimed yet that is six grants (1,800), not seven, and a fixed 2,100 read
// the unclaimed 300 as spent (plugins #1807: 634 / 2100 where the vendor's
// bills say 334 / 1800). When the bills can't account for the pool - they
// weren't read, the page came back full and may have left grants out, or
// daily_points is over every unexpired grant they list (a grant past
// expire_at not swept yet) - the grants are unknown, not 0, and the limit
// falls back to the vendor's 2,100, never under what daily_points says is
// left.
function dailyPoolLimit(bills, dailyRemain, dailyUnexpired) {
  const known = Array.isArray(bills?.items) && !bills.full && dailyUnexpired >= dailyRemain
  return known ? dailyUnexpired : Math.max(DAILY_POOL_CAP, dailyRemain, dailyUnexpired)
}

async function queryUsage(token, account = "") {
  const __eqStV33 = globalThis.__raccoonEntQueryV33 || (globalThis.__raccoonEntQueryV33 = { val: undefined, at: 0, badUntil: 0 }) // raccoon antirisk v3.3 final root seal (local patch)
  const __entTaskV33 = (__eqStV33.val !== undefined && Date.now() - __eqStV33.at < 30 * 60e3)
    ? Promise.resolve(__eqStV33.val)
    : (__eqStV33.badUntil > Date.now() ? Promise.resolve(__eqStV33.val || null)
      : apiGetJson("/api/web/auth/v1/entitlement_info", token).then((v) => { __eqStV33.val = v; __eqStV33.at = Date.now(); return v }).catch((e) => { if (e?.signIn === "expired") throw e; __eqStV33.badUntil = Date.now() + 30 * 60e3; return __eqStV33.val || null }))
  const [pool, entitlement, bills] = await Promise.all([
    availablePoints(token),
    __entTaskV33,
    allBills(token).catch(() => null),
  ])

  const avail = pool.avail

  // a daily_grant created today is the day's credits claimed: the claim
  // button (CLAIM_ACTION) goes, without waiting for the next day's check-in
  if (claimWaitsToday(account) && Array.isArray(bills?.items)) {
    const today = beijingTodayKey()
    if (bills.items.some((x) => String(x?.biz_type ?? "") === "daily_grant" && isCheckinGrantBill(x, today))) setClaimWait(account, "")
  }

  // entitlement_info answers 403 too (plugins #520): an unread plan is
  // left unsaid, not read as Free.
  const office = entitlement?.office ?? entitlement?.code ?? {}
  const proEnable = office?.pro_enable === true || entitlement?.code?.pro_enable === true
  const planType = office?.active_plan?.type || office?.plan_type || ""
  const plan = !entitlement ? undefined : proEnable ? (planType && planType !== "none" ? planType : "Pro") : "Free"
  const expireAt = office?.pro_expired_time || office?.active_plan?.subscription_expired_at || null

  // Sum only what the vendor actually reports as granted in bills.
  // If bills don't account for the current balance, report the balance with no window.
  let grantedFromBills = 0
  // The daily pool's unexpired grants are summed apart from the aggregate so
  // the window's limit can cover a larger grant schedule (300/day, 7 days).
  let dailyUnexpired = 0
  // Unexpired grants, for what each still holds (heldByGrants): daily ones
  // apart, since the vendor reports the daily pool's balance on its own.
  const live = []
  const expired = []
  const grantKeys = []
  const now = Date.now()
  for (const item of Array.isArray(bills?.items) ? bills.items : []) {
    const pts = Math.floor(Number(item?.points) || 0)
    if (pts <= 0) continue
    grantKeys.push(billKey(item))
    const expStr = typeof item?.expire_at === "string" ? item.expire_at : ""
    const expMs = expStr ? Date.parse(expStr) : 0
    if (expMs > 0 && expMs <= now) {
      expired.push({ pts, expMs })
      continue
    }
    grantedFromBills += pts
    const daily = String(item?.biz_type ?? "") === "daily_grant" && expMs > now
    if (daily) dailyUnexpired += pts
    live.push({ pts, expMs: expMs > now ? expMs : Infinity, daily })
  }
  // A grant past its expire_at can still be in the balance: the vendor takes
  // what is left of it some time later, not at expire_at (plugins #936: a
  // 9,623 balance against 9,600 of unexpired grants). Until then the balance
  // is made of it too, so the latest expired grants are counted back in, the
  // newest first, only as far as the balance needs them.
  expired.sort((a, b) => b.expMs - a.expMs)
  for (const g of expired) {
    if (grantedFromBills >= avail) break
    grantedFromBills += g.pts
  }
  // A balance a little over every grant the bills list (plugins #936: 9,623
  // against 9,600 of grants, none expired) holds credits that come back
  // outside income bills. That remainder is counted into the window, so
  // the card still shows one. A balance far over the bills is left
  // balance-only: the bills don't explain it.
  if (grantedFromBills > 0 && avail > grantedFromBills && avail - grantedFromBills <= avail / 10) {
    const grants = createHash("sha256").update(grantKeys.sort().join("\n")).digest("hex")
    const key = `${account}\n${grants}`
    if (!topBalance.has(key)) topBalance.set(key, savedTop(account, grants))
    const top = Math.max(avail, topBalance.get(key))
    topBalance.set(key, top)
    saveTop(account, grants, top)
    grantedFromBills = top
  }
  // What runs out next is what the soonest grant still holding credits
  // holds, not its face value (plugins #1776: a daily grant spent to 0 read
  // "300 即将过期" and weighed in routing). With the daily pool's balance
  // known, daily grants share daily_points and the rest share what is left
  // of the balance; without it, every grant shares the balance.
  const dailyKnown = typeof pool.daily === "number"
  const held = dailyKnown
    ? [
        ...heldByGrants(live.filter((g) => g.daily), pool.daily),
        ...heldByGrants(live.filter((g) => !g.daily), Math.max(0, avail - pool.daily)),
      ]
    : heldByGrants(live, avail)
  const next = nextToRunOut(held)
  const runsOutAt = next ? new Date(next.at).toISOString() : null
  const runsOut = next ? next.left : 0

  // The daily pool comes first when the vendor reports it: 300 credits a day,
  // each slice good for 7 days, read used / limit like the aggregate. It is
  // a detail (aside): the account goes on spending its other credits once
  // the pool is used up, so the aggregate Credits window is what routing
  // judges the account by (plugins #2152: 1,623 / 1,800 of the pool read the
  // account as 90% used while it had 9,259 of 12,300 credits left). What
  // lapses first still reaches routing: Credits carries runsOutAt / runsOut
  // for the soonest grant still holding credits (the daily pool's, as daily
  // grants share daily_points), which is what Use before expiry and Free
  // quota by expiry spend first (plugins #1178). The aside pool keeps its
  // own runsOutAt / runsOut for the card and the lapse reminder.
  const windows = []
  // A pool of 0 shows nothing: the account may have no daily grants at all,
  // and a "2,100 / 2,100 used" line would read the whole account as spent.
  // Credits then keeps its routing weight.
  const dailyRemain = typeof pool.daily === "number" && pool.daily > 0 ? Math.floor(pool.daily) : null
  if (dailyRemain !== null) {
    // The limit is what the unexpired daily grants add up to, so what is used
    // is those grants less what the vendor says is left (dailyPoolLimit).
    const limit = dailyPoolLimit(bills, dailyRemain, dailyUnexpired)
    const usedPts = Math.max(0, limit - dailyRemain)
    const dailyNext = nextToRunOut(heldByGrants(live.filter((g) => g.daily), dailyRemain))
    windows.push({
      name: "Daily pool",
      used: limit > 0 ? (100 * usedPts) / limit : 0,
      display: `${usedPts} / ${limit}`,
      amount: usedPts,
      limit,
      unit: "credits",
      aside: true,
      ...(dailyNext ? { runsOutAt: new Date(dailyNext.at).toISOString(), runsOut: dailyNext.left } : {}),
    })
  }

  if (grantedFromBills > 0 && grantedFromBills >= avail) {
    const used = grantedFromBills - avail
    windows.push({
      name: "Credits",
      used: (100 * used) / grantedFromBills,
      display: `${used} / ${grantedFromBills}`,
      amount: used,
      limit: grantedFromBills,
      unit: "credits",
      ...(runsOutAt ? { runsOutAt, runsOut } : {}),
    })
  } else if (dailyRemain !== null) {
    // The bills can't settle the total (unread, or a balance far over every
    // grant they list), yet the pool, aside, can't be all routing reads:
    // Credits is then the balance itself, a wallet's reading with no share.
    windows.push({
      name: "Credits",
      balance: avail,
      unit: "credits",
      ...(runsOutAt ? { runsOutAt, runsOut } : {}),
    })
  }

  if (windows.length === 0) {
    return {
      ...(plan ? { plan } : {}),
      ...(proEnable && expireAt ? { until: new Date(expireAt).toISOString() } : {}),
      balance: `${avail} credits`,
      windows,
    }
  }
  return {
    ...(plan ? { plan } : {}),
    ...(proEnable && expireAt ? { until: new Date(expireAt).toISOString() } : {}),
    windows,
  }
}

// heldByGrants says what each grant still holds of a balance. The bills give
// only a grant's face value (points), never what is left of it, and a busy
// account's spend bills can't all be read to settle them: a page holds at
// most 100 rows and paging.offset is ignored (see allBills). So spending is taken to draw on the grant that expires first (the
// vendor doesn't document its order; this is the order that wastes the
// least): the balance then sits in the grants that expire last. It is handed
// out from the grant that expires last backwards (one that never expires
// first), each holding at most its face value; what the grants can't hold
// (a remainder of a grant past expire_at not swept yet, or credits that came
// back outside income bills) is left out.
function heldByGrants(grants, balance) {
  let left = Math.max(0, Math.floor(Number(balance) || 0))
  return [...grants]
    .sort((a, b) => b.expMs - a.expMs)
    .map((g) => {
      const held = Math.min(g.pts, left)
      left -= held
      return { expMs: g.expMs, held }
    })
}

// nextToRunOut is when the soonest grant that still holds credits expires,
// and how much the grants expiring then hold, or null when none that
// expires holds any. A grant spent to 0 is passed over: nothing of it is
// lost, and RunsOutAt is when the soonest of what is left is lost.
function nextToRunOut(held) {
  let at = 0
  let left = 0
  for (const g of held) {
    if (g.held <= 0 || !Number.isFinite(g.expMs)) continue
    if (!at || g.expMs < at) {
      at = g.expMs
      left = g.held
    } else if (g.expMs === at) {
      left += g.held
    }
  }
  return at ? { at, left } : null
}

function usageAccount(a) {
  return String(a?.accountId || a?.uid || a?.phone || a?.name || "")
}

function billKey(item) {
  return String(item?.bill_id || item?.biz_id || `${item?.created_at ?? ""}:${item?.points ?? 0}:${item?.event_name ?? ""}`)
}

function isCheckinGrantBill(item, today) {
  const pts = Math.floor(Number(item?.points) || 0)
  if (pts <= 0) return false
  const createdAt = String(item?.created_at ?? "")
  let __dayOkV345 = createdAt.slice(0, 10) === today /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  try {
    let __msB = NaN
    if (/^\d+(\.\d+)?$/.test(createdAt.trim())) { const n = Number(createdAt.trim()); if (n > 1e9) __msB = n < 1e12 ? n * 1000 : n }
    else __msB = Date.parse(createdAt)
    if (Number.isFinite(__msB) && (/T|Z/i.test(createdAt) || /[+-]\d{2}:?\d{2}$/.test(createdAt))) __dayOkV345 = beijingTodayKey(__msB) === today
  } catch {}
  if (!__dayOkV345) return false
  const biz = String(item?.biz_type ?? "")
  return !biz || biz === "daily_grant" || biz === "reward_grant"
}

const desktopOnboardingSettled = new Set()

// CHECKIN_RECHECK_MS is when a check-in that found no daily grant today is
// asked again (its until): the grant can come later in the day, and a
// plugin's inactive is otherwise settled for the Beijing day from noon on.
const CHECKIN_RECHECK_MS = 30 * 60_000

// grantBillsToday are the income bills granted today (isCheckinGrantBill),
// read as the usage read reads them (allBills: the income filter first, so
// a busy account's spends don't push the day's grant out of view, as the
// newest 20 bills of every kind did). A read that fails throws.
async function grantBillsToday(token, today, fresh = false) {
  const bills = await allBills(token, fresh)
  if (!Array.isArray(bills?.items)) throw new Error("积分账单没有 items")
  return bills.items.filter((x) => isCheckinGrantBill(x, today))
}

// DAILY_CLAIM_HINT is where the day's credits are claimed by hand (plugins
// #2211). From 2026-12-09 Raccoon no longer grants them on its own: the
// user presses 「领取积分」 in the day's popup or 「每日积分领取」 under
// 资源用量 › 积分明细, before 24:00 Beijing time. The press is
// POST /api/web/points/v2/daily-claim/prepare, then an Aliyun captcha, then
// POST /api/web/points/v2/daily-claim with the claim token and the
// captcha's answer (captcha_param), as client 1.3.0 does it. A claim
// needs a human to answer that captcha, so the plugin never claims: it
// says the credits wait, and where.
const DAILY_CLAIM_HINT =
  "今日每日积分待领取：请在今天 24:00 前到小浣熊客户端或网页版（https://www.xiaohuanxiong.com/work）「资源用量 › 积分明细」点「每日积分领取」，完成验证后到账"

// CLAIM_PAGE is where the day's credits are claimed: Raccoon's web app,
// whose sidebar opens the day's claim card on its own while they wait.
const CLAIM_PAGE = `${SITE}/work`

// CLAIM_ACTION is the card's button while the day's credits wait (plugins
// #2290): a click opens CLAIM_PAGE in the user's own browser, where
// Raccoon's page asks prepare, runs its own captcha and claims, under the
// user's own sign-in there. The plugin sends nothing for it: no prepare, no
// captcha, no claim.
const CLAIM_ACTION = {
  id: "daily-claim",
  label: "Claim daily credits",
  labels: { zh: "领取每日积分", "zh-TW": "領取每日積分", ja: "デイリーポイントを受け取る", de: "Tagespunkte abholen" },
}

// CLAIM_OPENED is what the card says after the click.
const __OPEN_BROWSER_ACTION_V1 = {
  id: "open-account-browser",
  label: "Open account browser",
  labels: { zh: "打开该账号浏览器", "zh-TW": "開啟該帳號瀏覽器", ja: "アカウントブラウザを開く", de: "Konto-Browser öffnen" },
}
const __CHECKIN_CARD_ACTION_V1 = {
  id: "account-checkin-card",
  label: "Check in",
  labels: { zh: "签到", "zh-TW": "簽到", ja: "チェックイン", de: "Einchecken" },
}
function __camV1DecodeJwt(tok) {
  try {
    const p = String(tok || "").split(".")[1] || ""
    return JSON.parse(Buffer.from(p + "=".repeat((4 - p.length % 4) % 4), "base64").toString("utf8"))
  } catch { return null }
}
function __camV1FindAccountProxyPort(phone, uid) { // raccoon sticky auto ip allocator v1 (local patch)
  try {
    const cfg = JSON.parse(readFileSync(((process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")) + "/raccoon-proxies.json"), "utf8"))
    const acc = cfg.accounts || {}
    const ph = phone ? String(phone) : ""
    const u = uid ? String(uid) : ""
    const keys = []
    if (ph) keys.push(ph)
    if (u) keys.push("pool:" + u.slice(0, 24), u)
    keys.push("default")
    for (const k of keys) {
      const v = acc[k]
      if (typeof v === "string" && v) {
        const m = v.match(/:(\d+)$/)
        if (m) return Number(m[1])
      }
    }
  } catch {}
  return 18301
}

function __camV1WriteProfileNet(dir, port) {
  const pac = 'function FindProxyForURL(url, host) { if (shExpMatch(host, "sta-volc.xiaohuanxiong.com") || dnsDomainIs(host, ".sta-volc.xiaohuanxiong.com") || host === "localhost" || host === "127.0.0.1") return "DIRECT"; return "PROXY 127.0.0.1:' + port + '"; }\n'
  __fsNsV39.writeFileSync(dir + "/raccoon.pac", pac, "utf8")
  const pacFileUrl = "file:///" + (dir + "/raccoon.pac").replace(/\\/g, "/")
  const desired = new Map([
    ["network.proxy.type", "2"],
    ["network.proxy.autoconfig_url", JSON.stringify(pacFileUrl)],
    ["network.proxy.socks_remote_dns", "true"],
    ["media.peerconnection.enabled", "false"],
    ["dom.webnotifications.enabled", "false"],
    ["network.trr.mode", "5"],
    ["network.http.http3.enable", "false"],
    ["network.http.alt-svc.enabled", "false"],
  ])
  const outLines = []
  const seen = new Set()
  try {
    const prev = __fsNsV39.readFileSync(dir + "/user.js", "utf8")
    for (const rawLine of prev.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line) continue
      const m = rawLine.match(/^\s*user_pref\(\s*"([^"]+)"\s*,\s*([\s\S]*?)\s*\);\s*$/)
      if (!m) { outLines.push(rawLine); continue }
      const k = m[1]
      if (seen.has(k)) continue
      seen.add(k)
      const val = desired.has(k) ? desired.get(k) : m[2]
      outLines.push('user_pref(' + JSON.stringify(k) + ', ' + val + ');')
    }
  } catch {}
  for (const [k, v] of desired) {
    if (!seen.has(k)) outLines.push('user_pref(' + JSON.stringify(k) + ', ' + v + ');')
  }
  if (!seen.has("browser.privatebrowsing.autostart")) outLines.push('user_pref("browser.privatebrowsing.autostart", false);')
  if (!seen.has("intl.accept_languages")) outLines.push('user_pref("intl.accept_languages", "zh-CN, zh, en-US, en");')
  if (!seen.has("network.proxy.socks_remote_dns")) outLines.push('user_pref("network.proxy.socks_remote_dns", true);')
  if (!seen.has("network.proxy.socks_version")) outLines.push('user_pref("network.proxy.socks_version", 5);')
  if (!seen.has("media.peerconnection.enabled")) outLines.push('user_pref("media.peerconnection.enabled", false);')
  if (!seen.has("media.peerconnection.ice.no_host")) outLines.push('user_pref("media.peerconnection.ice.no_host", true);')
  if (!seen.has("media.peerconnection.ice.default_address_only")) outLines.push('user_pref("media.peerconnection.ice.default_address_only", true);')
  if (!seen.has("media.peerconnection.ice.proxy_only_if_behind_proxy")) outLines.push('user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);') // raccoon ip leak guard & fast lock v2 (local patch)
  __fsNsV39.writeFileSync(dir + "/user.js", outLines.join("\n") + "\n", "utf8")
}

async function __camV1SeedXhxToken(dir, token) {
  const pyExe = "D:/Tools/camoufox/venv/Scripts/python.exe"
  const tplCandidates = [
    "D:/小浣熊养号/camoufox-default-profile/cookies.sqlite",
    "D:/小浣熊养号/camoufox-profiles/" + __fsNsV39.readdirSync("D:/小浣熊养号/camoufox-profiles").find((n) => { try { return __fsNsV39.statSync("D:/小浣熊养号/camoufox-profiles/" + n + "/cookies.sqlite").isFile() } catch { return false } }) + "/cookies.sqlite",
  ]
  const ckPath = dir + "/cookies.sqlite"
  const F = __fsNsV39
  if (!F.existsSync(ckPath)) {
    let copied = false
    for (const t of tplCandidates) {
      try { F.copyFileSync(t, ckPath); copied = true; break } catch {}
    }
  }
  const py = [
    "import sqlite3,sys,time,os",
    "p,t=sys.argv[1],sys.argv[2]",
    "c=sqlite3.connect(p,timeout=15)",
    "try:",
    "    c.execute(\"INSERT OR REPLACE INTO moz_cookies (originAttributes,name,value,host,path,expiry,lastAccessed,creationTime,isSecure,isHttpOnly,sameSite,schemeMap) VALUES ('','xhx_token',?, '.xiaohuanxiong.com','/',?,?,?,1,1,0,2)\",(t,(int(time.time())+30*86400)*1000,int(time.time()*1000),int(time.time()*1000000)))",
    "    c.commit()",
    "except Exception as e:",
    "    c.execute(\"CREATE TABLE IF NOT EXISTS moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes))\")",
    "    c.execute(\"INSERT OR REPLACE INTO moz_cookies (originAttributes,name,value,host,path,expiry,lastAccessed,creationTime,isSecure,isHttpOnly) VALUES ('','xhx_token',?, '.xiaohuanxiong.com','/',?,?,?,1,1)\",(t,(int(time.time())+30*86400)*1000,int(time.time()*1000),int(time.time()*1000000)))",
    "    c.commit()",
    "c.close()",
    "for ext in ('-wal','-shm'):",
    "    try: os.remove(p+ext)",
    "    except OSError: pass",
  ].join("\n")
  const { execFileSync } = await import("node:child_process")
  execFileSync(pyExe, ["-c", py, ckPath, token], { timeout: 20000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] })
}
async function __camOpenAccountBrowserV1(auth) {
  if (process.env.RACCOON_OPEN_BROWSER_CHROME !== "0") {
    try { const __crRes = await __crOpenAccountBrowser(auth); if (__crRes) return __crRes } catch {}
  }
  const tok = auth?.access || ""
  if (!tok) return { message: "No access token", messages: { zh: "该账号没有可用登录态（请先登录）" } }
  const cl = __camV1DecodeJwt(tok) || {}
  const uid = auth?.uid || cl.sub || ""
  const phone = auth?.phone || cl.phone || cl.phone_number || ""
  globalThis.__camAcctWinPids = globalThis.__camAcctWinPids || {}
  const { execFileSync: __efs, spawn: sp } = await import("node:child_process")
  const camExe = "D:/Tools/camoufox/browser/camoufox.exe"
  const pyExe = "D:/Tools/camoufox/venv/Scripts/python.exe"
  const findRunningPids = (profileDir) => {
    try {
      const base = String(profileDir || "").replace(/\\/g, "/").split("/").pop().toLowerCase()
      const ps = __efs("powershell.exe", ["-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name='camoufox.exe'\" | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"], { windowsHide: true, timeout: 10000, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }) || ""
      let arr = []
      try { arr = JSON.parse(String(ps).trim() || "[]") } catch {}
      if (!Array.isArray(arr)) arr = arr ? [arr] : []
      const pids = []
      for (const p of arr) {
        const cmd = String(p?.CommandLine || "").replace(/\//g, "\\").toLowerCase()
        if (cmd && base && cmd.includes(base) && cmd.includes("-profile")) {
          const pid = Number(p.ProcessId)
          if (pid) pids.push(pid)
        }
      }
      return pids
    } catch { return [] }
  }
  const activatePid = (pid) => {
    try {
      __efs("powershell.exe", ["-NoProfile", "-Command", "(New-Object -ComObject WScript.Shell).AppActivate(" + Number(pid) + ") | Out-Null"], { windowsHide: true, timeout: 8000, stdio: "ignore" })
    } catch {}
  }
  const camMapPath = "D:/小浣熊养号/camoufox-accounts.json"
  let m = { byUid: {}, byPhone: {} }
  try { m = JSON.parse(__fsNsV39.readFileSync(camMapPath, "utf8")) } catch {}
  m.byUid = m.byUid || {}; m.byPhone = m.byPhone || {}
  let entry = (uid && m.byUid[uid]) || (phone && m.byPhone[phone]) || null
  let dir = entry?.profileDir
  if (!dir) {
    dir = "D:/小浣熊养号/camoufox-profiles/acct-" + String(uid || Date.now()).replace(/[^A-Za-z0-9_-]/g, "").slice(-24)
    entry = { ...(entry || {}), profileDir: dir, phone, uid }
  }
  __fsNsV39.mkdirSync(dir, { recursive: true })
  const port = Number(__camV1FindAccountProxyPort(phone, uid) || entry?.proxyPort || 18301)
  entry = { ...entry, proxyUrl: "http://127.0.0.1:" + port, proxyPort: port, phone, uid, updatedAt: Date.now() }
  if (uid) m.byUid[uid] = entry
  if (phone) m.byPhone[phone] = entry
  try { __fsNsV39.writeFileSync(camMapPath, JSON.stringify(m, null, 2), "utf8") } catch {}
  __camV1WriteProfileNet(dir, port)

  const runningPids = findRunningPids(dir)
  if (runningPids.length) { // raccoon seed expiry-ms & reopen-reseed & visitor-filter v2 (local patch)
    for (const rp of runningPids) {
      try { __efs("taskkill", ["/PID", String(rp)], { windowsHide: true, stdio: "ignore", timeout: 5000 }) } catch {}
    }
    const __t0 = Date.now()
    while (Date.now() - __t0 < 8000) {
      const still = findRunningPids(dir)
      if (!still.length) break
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400)
    }
    for (const rp of findRunningPids(dir)) {
      try { __efs("taskkill", ["/F", "/T", "/PID", String(rp)], { windowsHide: true, stdio: "ignore", timeout: 5000 }) } catch {}
    }
  }

  for (const lf of [dir + "/parent.lock", dir + "/.parentlock"]) {
    try { if (__fsNsV39.existsSync(lf)) __fsNsV39.unlinkSync(lf) } catch {}
  }

  try {
    const out = __efs(pyExe, ["-X", "utf8", "D:/Tools/camoufox/seed-web-sqlite.py", dir, tok, "http://127.0.0.1:" + port], { timeout: 40000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"], encoding: "utf-8" })
    if (!String(out || "").includes("SEED_SQLITE_OK")) throw new Error("seed returned invalid output: " + String(out).slice(0, 120))
  } catch (e) {
    const msg = "写入该账号浏览器登录态失败（未打开新窗口，请稍后再点一次）：" + String(e?.message || e).slice(0, 140)
    return { message: msg, messages: { zh: msg } }
  }

  try {
    const __xsP = dir + "/xulstore.json"
    let __xs = {}
    try { __xs = JSON.parse(__fsNsV39.readFileSync(__xsP, "utf8")) || {} } catch {}
    __xs["chrome://browser/content/browser.xhtml"] = Object.assign({}, __xs["chrome://browser/content/browser.xhtml"] || {}, { "main-window": { sizemode: "normal", screenX: "80", screenY: "50", width: "1200", height: "760" } })
    writeFileSync(__xsP, JSON.stringify(__xs), "utf8")
  } catch {}
  const child = sp(camExe, ["-no-remote", "-new-instance", "-profile", dir, "-width", "1200", "-height", "760", "https://www.xiaohuanxiong.com/work?lang=zh"], { detached: true, stdio: "ignore", windowsHide: false, env: { ...process.env, CAMOU_CONFIG_1: "{\"window.outerWidth\":1200,\"window.outerHeight\":760,\"window.innerWidth\":1200,\"window.innerHeight\":676,\"window.screenX\":80,\"window.screenY\":50,\"screen.width\":1920,\"screen.height\":1080,\"screen.availWidth\":1920,\"screen.availHeight\":1040}" } } /* raccoon camoufox CAMOU_CONFIG 1200x760 v1 (local patch) */) /* raccoon camoufox sqlite login open + pid profile guard v1 (local patch) */
  child.unref()
  if (uid && child.pid) globalThis.__camAcctWinPids[uid] = child.pid
  const msg = "已打开该账号已登录的小浣熊工作台窗口（账号：" + (phone || String(uid).slice(-8)) + "，出口代理端口：" + port + "）"
  return { message: msg, messages: { zh: msg } }
}

const CLAIM_OPENED = {
  message:
    "Raccoon's web app is open in your browser. Signed in there as this account, press 「领取积分」 on the daily credits card, or 「每日积分领取」 under 「资源用量 › 积分明细」.",
  messages: {
    zh: "已在浏览器打开小浣熊网页版。确认登录的是这个账号，在每日积分卡片上点「领取积分」，或到「资源用量 › 积分明细」点「每日积分领取」。",
    "zh-TW": "已在瀏覽器打開小浣熊網頁版。確認登入的是這個帳號，在每日積分卡片上點「领取积分」，或到「资源用量 › 积分明细」點「每日积分领取」。",
    ja: "ブラウザで小浣熊のウェブ版を開きました。このアカウントでログインしていることを確かめて、デイリーポイントのカードの「领取积分」か、「资源用量 › 积分明细」の「每日积分领取」を押してください。",
    de: "Raccoons Web-App ist im Browser geöffnet. Dort mit diesem Konto angemeldet, drücke 「领取积分」 auf der Karte der Tagespunkte oder 「每日积分领取」 unter 「资源用量 › 积分明细」.",
  },
}

// claimWaiting is the Beijing day each account's credits were last seen
// waiting to be claimed (the check-in's claimable), "" when not, by
// usageAccount. It is kept on disk beside the top balances, so a restarted
// host still shows the button: magpie asks a captcha's check-in no more
// that day.
const claimWaiting = new Map()

const claimWaitFile = () => join(dirname(topBalanceFile()), "raccoon-daily-claim.json")

function readClaimWaits() {
  try {
    const raw = JSON.parse(readFileSync(claimWaitFile(), "utf8"))
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
  } catch {
    return {}
  }
}

// claimWaitsToday: the account's credits wait to be claimed today.
function claimWaitsToday(account) {
  if (!account) return false
  if (!claimWaiting.has(account)) {
    const day = readClaimWaits()[account]
    claimWaiting.set(account, typeof day === "string" ? day : "")
  }
  return claimWaiting.get(account) === beijingTodayKey()
}

// setClaimWait records the day the account's credits wait ("" for none),
// written through a temp file and a rename; a failed write keeps the
// memory copy.
function setClaimWait(account, day) {
  if (!account) return
  claimWaiting.set(account, day)
  try {
    const file = claimWaitFile()
    const all = readClaimWaits()
    if ((all[account] ?? "") === day) return
    if (day) all[account] = day
    else delete all[account]
    mkdirSync(dirname(file), { recursive: true })
    const tmp = `${file}.${process.pid}.tmp`
    writeFileSync(tmp, JSON.stringify(all))
    renameSync(tmp, file)
  } catch {}
}

// dailyClaimOf is the day's claim as setting_info says it
// (daily_point_claim, which client 1.3.0 reads to open its claim popup):
// "claimable" (waits to be claimed), "claimed", or "" when the account's
// credits aren't claimed by hand or the answer says neither (the bills
// then decide, as before).
function dailyClaimOf(info) {
  const c = info?.daily_point_claim
  if (!c || typeof c !== "object" || c.enabled !== true) return ""
  return c.status === "claimable" || c.status === "claimed" ? c.status : ""
}

// performCheckIn calls setting_info, which the vendor's clients call on
// opening and which handed out the day's credits until Raccoon made them
// claimed by hand (plugins #2211), and claims the desktop onboarding grant
// once. Where setting_info says the day's credits are claimed by hand
// (dailyClaimOf), that decides the day: claimable is a captcha (the user
// claims them in Raccoon, the plugin never does), claimed is done.
// Otherwise setting_info answering is no proof of a grant (plugins #1809:
// accounts with no daily_grant today read "今日已签到"), so what it comes
// to is read from the income bills:
//   - a grant bill not there before the call: claimed, with its points;
//   - a daily_grant created today (Beijing day) already there: done;
//   - none today: inactive, said so, and asked again in 30 minutes (until);
//   - bills that can't be read after the call: failed, tried again later.
// A before-read that fails leaves only claimed from done untold: a grant
// today then reads done, never claimed.
async function __rV2WithJsonFileLock(filePath, fn) {
  const g = globalThis
  const k = "__rV2LockChain__" + String(filePath)
  const prev = g[k] || Promise.resolve()
  let release
  const cur = new Promise(r => { release = r })
  g[k] = prev.then(() => cur, () => cur)
  await prev
  try { return await fn() } finally { release() }
}
async function performCheckIn(a, save) {
  const token = a.access
  const today = beijingTodayKey()

  // Snapshot today's grant bills before triggering setting_info so a second
  // check-in on the same day reports "done" rather than "claimed" again.
  let beforeKeys = null
  try {
    beforeKeys = new Set((await grantBillsToday(token, today, true) /* raccoon antirisk v3.4.5 round2 seal (local patch) */).map(billKey))
  } catch {}

  const claim = dailyClaimOf(
    await apiGetJson("/api/web/office/v3/setting_info", token, {
      ...desktopHeaders(),
      "X-Raccoon-Language": "zh",
    }),
  )
  // the card's claim button (CLAIM_ACTION) shows while they wait
  setClaimWait(usageAccount(a), claim === "claimable" ? today : "")

  let onboardingPts = 0
  const accountKey = a?.uid || a?.accountId || a?.access
  const alreadySettled = a?.onboardingSettled || (a?.source === "desktop" && desktopOnboardingSettled.has(accountKey))
  if (!alreadySettled) {
    const grant = await claimDesktopOnboardingGrant(token)
    onboardingPts = grant.points
    if (grant.settled) {
      if (a?.source === "desktop") {
        desktopOnboardingSettled.add(accountKey)
      } else if (save) {
        await save({ ...a, onboardingSettled: true }).catch(() => {})
      }
    }
  }

  let after
  try {
    after = await grantBillsToday(token, today, true) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  } catch (e) {
    if (e?.status === 401) throw e
    // the onboarding grant answered for itself; the day's grant is unknown
    if (onboardingPts > 0) {
      return {
        // the day's credits still wait for their captcha, so the check-in
        // reads captcha (with the credit it did claim): a claimed row keeps
        // the message in its tooltip alone (plugins #2226)
        outcome: claim === "claimable" ? "captcha" : (claim === "claimed" ? "done" : "inactive"), /* raccoon antirisk v3.4.5 round2 seal (local patch) */
        credit: onboardingPts,
        until: claim === "claimable" || claim === "claimed" ? undefined : new Date(Date.now() + CHECKIN_RECHECK_MS).toISOString(),
        message: `桌面端首次登录奖励 +${onboardingPts}` + (claim === "claimable" ? `；${DAILY_CLAIM_HINT}` : (claim === "claimed" ? "；今日每日积分已领取" : "；今日每日积分尚未确认到账")),
      }
    }
    if (claim === "claimable") return { outcome: "captcha", message: DAILY_CLAIM_HINT }
    if (claim === "claimed") return { outcome: "done", message: "今日每日积分已领取" }
    return {
      outcome: "failed",
      message: `读不到积分账单，无法确认今日是否已签到：${e?.message ?? String(e)}`,
    }
  }

  let newlyGranted = 0
  let hasNewRewardBill = false
  const names = []
  if (beforeKeys) {
    after.forEach((item) => {
      if (beforeKeys.has(billKey(item))) return
      const pts = Math.floor(Number(item?.points) || 0)
      newlyGranted += pts
      if (String(item?.biz_type ?? "") === "reward_grant") hasNewRewardBill = true
      const ev = String(item?.event_name || "积分发放")
      if (!names.includes(ev)) names.push(ev)
    })
  }

  // Sum daily check-in bills and the one-time onboarding grant when both land
  // in one call, unless the onboarding grant is already present as a new
  // reward_grant bill in the income bills (which would double-count it).
  if (onboardingPts > 0 && !hasNewRewardBill) {
    newlyGranted += onboardingPts
    if (!names.includes("桌面端首次登录奖励")) names.push("桌面端首次登录奖励")
  }

  const totalCredit = newlyGranted
  if (totalCredit > 0) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
    const __hasDailyV345 = after.some((item) => String(item?.biz_type ?? "") === "daily_grant")
    if (__hasDailyV345) return { outcome: "done", credit: totalCredit, message: `${names.join(" + ") || "今日积分"} +${totalCredit}（今日已签到）` } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    if (claim === "claimed" || __hasDailyV345) return { outcome: "done", credit: totalCredit, message: `${names.join(" + ") || "今日积分"} +${totalCredit}（今日已签到）` }
    return {
      outcome: "inactive",
      credit: totalCredit,
      message: `${names.join(" + ") || "新手奖励"} +${totalCredit}（已入账）；今日每日积分尚未确认领取，可领取后再点签到`,
      until: new Date(Date.now() + CHECKIN_RECHECK_MS).toISOString(),
    }
  }
  if (after.some((item) => String(item?.biz_type ?? "") === "daily_grant")) {
    return {
      outcome: "done",
      message: "今日已签到",
    }
  } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  if (claim === "claimable") return { outcome: "captcha", message: DAILY_CLAIM_HINT }
  if (claim === "claimed") return { outcome: "done", message: "今日每日积分已领取" }
  return {
    outcome: "inactive",
    message: "今日每日积分未入账：收入账单里还没有今天的每日发放（daily_grant）",
    until: new Date(Date.now() + CHECKIN_RECHECK_MS).toISOString(),
  }
}

// ---- Sign-in flows ----------------------------------------------------------

function buildAuthorizeUrl(state) {
  const u = new URL("/code/authorize", mainOrigin())
  u.searchParams.set("login_source", "desktop")
  u.searchParams.set("appname", "办公小浣熊客户端")
  u.searchParams.set("state", state)
  return u.toString()
}

function parseCallbackInput(raw, expectedState) {
  const text = String(raw ?? "").trim()
  if (!text) throw new Error("请输入回调链接或 Token")
  if (text.startsWith("{")) {
    const obj = JSON.parse(text)
    const access = stripBearer(obj?.access_token ?? obj?.accessToken)
    const refresh = stripBearer(obj?.refresh_token ?? obj?.refreshToken)
    if (!access) throw new Error("JSON 中缺少 access_token")
    return { direct: { access, refresh } }
  }
  if (text.split(".").length === 3 && !text.includes("://")) {
    return { direct: { access: stripBearer(text), refresh: "" } }
  }
  let u
  try {
    u = new URL(text)
  } catch {
    throw new Error("无效的回调链接或 Token 格式")
  }
  const code = (u.searchParams.get("code") || "").trim()
  const state = (u.searchParams.get("state") || "").trim()
  if (!code) throw new Error("回调链接中缺少授权码 code")
  if (expectedState && state && state !== expectedState) {
    throw new Error("回调链接 state 不匹配，请使用本次打开页面产生的回调链接")
  }
  return { code }
}

async function exchangeAuthCode(code, proxyUrl) { // raccoon antirisk v3.4.1 residual seal (local patch) // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch)
  const res = await fetch(`${authBase()}/login_with_authorization_code`, {
    method: "POST",
    headers: officialControlHeaders("", { "Content-Type": "application/json", Accept: "application/json" }),
    body: JSON.stringify({ authorization_code: code }),
    signal: AbortSignal.timeout(30_000), ...__rSrLoginProxyInitV341(proxyUrl),
  })
  const payload = await res.json().catch(() => ({}))
  if (payload?.code === 200035) {
    throw new Error("授权码已失效，请重新发起网页登录")
  }
  const data = payload?.data ?? {}
  const access = stripBearer(data?.access_token)
  const refresh = stripBearer(data?.refresh_token)
  if (!res.ok || !access || !refresh) {
    throw new Error(vendorErrorText(payload, `换取凭证失败 (HTTP ${res.status})`))
  }
  return { access, refresh }
}

async function toSuccessAuth(access, refresh, extra = {}, proxyUrl = undefined) { // raccoon per-account proxy binding fidelity v1 (local patch)
  const claims = decodeJwtClaims(access)
  const uid = extractUserId(claims)
  const name = extractDisplayName(claims)
  const expires = jwtExpiryMs(access)
  const phone = await Promise.race([accountPhoneOf(access, proxyUrl === "__DIRECT__" ? "__DIRECT__" : proxyUrl), new Promise((res) => setTimeout(() => res(""), 10000))]) /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  return {
    type: "success",
    access,
    refresh: refresh || "",
    expires,
    // accountId is the account's identity in magpie (its user-set name, proxy,
    // model picks and a gateway key's list hang off it), so it stays what main
    // computes; the phone is a separate field (`phone`, `cardName`) that usage
    // shows as the card's name.
    accountId: name || (uid ? `Raccoon-${uid}` : PROVIDER_NAME),
    ...(phone ? { phone, cardName: phone } : {}),
    uid: uid || "",
    ...(name ? { name } : {}),
    ...extra,
  }
}

async function browserSignIn(timeoutMs = 10 * 60 * 1000, opts = {}) { // raccoon chrome login persistent profile v1 (local patch)
  // Never hand out a stale in-flight login promise: a fresh click cancels the previous attempt and opens a new window at once.
  try { if (typeof globalThis.__rLoginCancelPrevV3 === "function") globalThis.__rLoginCancelPrevV3() } catch {}
  globalThis.__rLoginCancelPrevV3 = null
  const ret = await __browserSignInImplV2(timeoutMs, opts)
  if (ret && typeof ret.__cancelV3 === "function") globalThis.__rLoginCancelPrevV3 = ret.__cancelV3
  if (ret && typeof ret.callback === "function" && !ret.__v3Wrapped) {
    const cb0 = ret.callback
    ret.__v3Wrapped = true
    ret.callback = async (...a) => {
      try { return await cb0(...a) }
      finally { if (globalThis.__rLoginCancelPrevV3 && globalThis.__rLoginCancelPrevV3 === ret.__cancelV3) globalThis.__rLoginCancelPrevV3 = null }
    }
  }
  return ret
}
async function __rV2ProfileXhxToken(uid) {
  try {
    const dirs = []
    try {
      const map = JSON.parse(readFileSync("D:/小浣熊养号/camoufox-accounts.json", "utf8"))
      for (const v of Object.values(map?.byUid || {})) if (v && v.profileDir) dirs.push(String(v.profileDir))
      for (const v of Object.values(map?.byPhone || {})) if (v && v.profileDir) dirs.push(String(v.profileDir))
    } catch {}
    const seen = new Set()
    const uniq = dirs.filter(d => (seen.has(d) ? false : (seen.add(d), true)))
    let best = null
    for (const d of uniq) {
      try {
        const f = d.replace(/[\/]+$/, "") + "/cookies.sqlite"
        if (!statSync(f).isFile()) continue
        let buf = readFileSync(f)
        try { buf = Buffer.concat([buf, readFileSync(f + "-wal")]) } catch {}
        const raw = buf.toString("latin1").match(/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_\-]{30,}\.[A-Za-z0-9_\-]{20,}/g) || []
        for (const tok of raw) {
          try {
            const p = tok.split(".")[1] || ""
            const cl = JSON.parse(Buffer.from(p + "=".repeat((4 - p.length % 4) % 4), "base64").toString("utf8"))
            if (!cl || cl.iss !== "xiaohuanxiong.com/iam" || cl.owner_type === "visitors") continue // raccoon seed expiry-ms & reopen-reseed & visitor-filter v2 (local patch)
            if (uid && cl.sub !== uid) continue
            if (Number(cl.exp || 0) * 1000 <= Date.now() + 3600000) continue
            if (!best || Number(cl.exp) > best.exp) best = { tok, exp: Number(cl.exp) }
          } catch {}
        }
      } catch {}
    }
    return best ? best.tok : ""
  } catch { return "" }
}
// raccoon no-cdp pure native login v9 (local patch): pure native Chrome OAuth loopback (zero debug flags, zero CDP, zero JS injection)
// v9.1 root-cause fix (2026-12-30):
//   Root cause of "window never appears / flashes and closes": old pre-launch cleanup spawned an ASYNC pythonw killer
//   and started Chrome immediately. The pythonw process woke up 2-3s later (cold start), enumerated --user-data-dir
//   matches, and TerminateProcess-killed the BRAND NEW Chrome (exit code 0, History urls=0, both at 08:21 and 08:32).
//   Fix: single independent pythonw keeper (rac-v9-keeper.py) runs sequentially:
//     1) synchronously clean leftover Chrome of THIS profile and wait for exit (singleton lock free),
//     2) launch Chrome CREATE_SUSPENDED inside its own Win32 Job Object (KILL_ON_JOB_CLOSE), resume it,
//     3) own ONLY that Job for closing: WM_CLOSE first (cookie flush), TerminateJobObject only on its own Job after grace.
//   Zero PowerShell / taskkill inside magpie-bun. Signal (host cancel) wired to close window and finish login promptly.
function __crNoCdpV9Enabled() {
  if ((process.env.RACCOON_LOGIN_BROWSER || "chrome").toLowerCase() === "camoufox") return false
  if (process.env.RACCOON_LOGIN_CDP === "1") return false
  return process.env.RACCOON_LOGIN_NO_CDP !== "0"
}
function __crPythonwV91() {
  const cands = [
    process.env.RACCOON_V9_PYTHONW || "",
    (__rSrHome() + "/AppData/Local/Programs/Python/Python311/pythonw.exe"),
    "C:/Users/admin1/AppData/Local/Programs/Python/Python311/pythonw.exe",
    process.env.LOCALAPPDATA ? process.env.LOCALAPPDATA + "\\Programs\\Python\\Python311\\pythonw.exe" : "",
  ].filter(Boolean)
  for (const p of cands) { try { if (__crFs.existsSync(p)) return p } catch {} }
  return "pythonw.exe"
}
function __crKeeperScriptV91() {
  return process.env.RACCOON_V9_KEEPER || (__bundledScriptsDir ? (__bundledScriptsDir + "/rac-v9-keeper.py") : "D:/Tools/raccoon-no-cdp/rac-v9-keeper.py")
}
// Spawn the independent keeper which synchronously cleans old Chrome of this profile, then launches & owns the new one.
// Returns { ok, close } — close() writes the flag file to close THIS Chrome's Job only.
function __crSpawnKeeperV91(exe, dir, proxyUrl, startUrl) {
  try {
    const script = __crKeeperScriptV91()
    const pyw = __crPythonwV91()
    if (!__crFs.existsSync(script) || !__crFs.existsSync(pyw)) return { ok: false, close: () => {}, directFallback: true }
    __crFs.mkdirSync(dir, { recursive: true })
    const stamp = process.pid + "-" + Date.now() + "-" + Math.floor(Math.random() * 1e6)
    const closeFile = String(dir) + "/.rac-v9-keeper-close-" + stamp + ".flag"
    const urlFile = String(dir) + "/.rac-v9-keeper-url-" + stamp + ".txt"
    try { __crFs.writeFileSync(urlFile, String(startUrl), "utf8") } catch {}
    const argv = [script, "--dir", String(dir), "--close-file", closeFile, "--url-file", urlFile, "--chrome", String(exe), "--log", __crLoginLogPath(), "--timeout-min", "12"]
    if (proxyUrl) argv.push("--proxy", String(proxyUrl))
    const child = __crCp.spawn(pyw, argv, { stdio: "ignore", windowsHide: true, detached: true })
    child.unref()
    let fired = false
    return {
      ok: true,
      directFallback: false,
      close: () => {
        if (fired) return
        fired = true
        try { __crFs.writeFileSync(closeFile, "1") } catch {}
      },
      goneFile: closeFile + ".gone",
    }
  } catch {
    return { ok: false, close: () => {}, directFallback: true }
  }
}
// Used by __crLaunchChrome wrapper (card "open browser" button): pure native, owned by keeper Job.
function __crLaunchPureChromeV9(exe, dir, proxyUrl, startUrl) {
  try {
    __crFs.mkdirSync(dir, { recursive: true })
    const k = __crSpawnKeeperV91(exe, dir, proxyUrl, startUrl)
    if (k.ok) {
      globalThis.__rLastKeeperV91 = k
      return { ok: true, pid: 1, alreadyPid: 0 }
    }
    const args = [
      "--user-data-dir=" + dir, "--no-first-run", "--no-default-browser-check",
      "--disable-session-crashed-bubble", "--hide-crash-restore-bubble", "--lang=zh-CN",
      "--window-position=60,30", "--window-size=1280,900",
    ]
    if (proxyUrl) { args.push("--proxy-server=" + proxyUrl); args.push("--proxy-bypass-list=127.0.0.1;localhost") } else { args.push("--no-proxy-server") }
    args.push(startUrl)
    const child = __crCp.spawn(exe, args, { detached: true, stdio: "ignore", windowsHide: false })
    child.unref()
    return { ok: !!(child && child.pid), pid: (child && child.pid) || 0, alreadyPid: 0 }
  } catch { return { ok: false, pid: 0, alreadyPid: 0 } }
}

async function __browserSignInImplPureV9(timeoutMs = 10 * 60 * 1000, opts = {}) { // raccoon no-cdp pure native login v9 (local patch)
  const state = randomBytes(32).toString("hex")
  const url = new URL(buildAuthorizeUrl(state))
  url.searchParams.set("desktop_callback", "loopback")
  url.searchParams.set("lang", "zh")
  let complete, timer, origin, settled = false, received = false, server /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  let __loginExchangeProxyV40 = ""
  let __crInfo = null
  let keeper = null
  let __cbSigCleanup = null
  const gonePoll = { t: null }
  const logLine = (m) => { try { __crFs.appendFileSync(__crLoginLogPath(), new Date().toISOString() + " " + m + "\n") } catch {} }
  const done = new Promise((resolve) => { complete = resolve })
  const finish = (result) => {
    if (settled) return
    settled = true
    __rSrSetLoginProxyCtxV341("")
    clearTimeout(timer)
    if (gonePoll.t) { clearInterval(gonePoll.t); gonePoll.t = null }
    if (opts && opts.__signal && __onAbortV91) { try { opts.__signal.removeEventListener("abort", __onAbortV91) } catch {} }
    if (__cbSigCleanup) { try { __cbSigCleanup() } catch {} __cbSigCleanup = null }
    try { if (__crInfo?.reservation?.resId) __rSrReleaseLoginV40(__crInfo) } catch {}
    complete(result)
    try { server.close(); server.closeIdleConnections?.() } catch {}
    // Close Chrome window shortly after result is ready (let loopback HTTP response flush first).
    try {
      const k = keeper
      if (k) setTimeout(() => { try { k.close() } catch {} }, result?.type === "success" ? 900 : 80)
    } catch {}
  }
  function __onAbortV91() { logLine("pure v9.1 sign-in aborted by host signal"); finish({ type: "failed", error: "已取消登录" }) }

  server = createServer(async (req, res) => {
    const replyHtml = (status, html) => {
      res.writeHead(status, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      })
      res.end("<!doctype html><meta charset=\"utf-8\"><title>商汤小浣熊登录</title><body style=\"font-family:system-ui,'Microsoft YaHei',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0\"><div style=\"max-width:520px;padding:32px;background:#1e293b;border-radius:16px;line-height:1.8\">" + html + "</div></body>")
    }
    const reply = (status, text) => {
      res.writeHead(status, {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'",
      })
      res.end(text)
    }
    const u = new URL(req.url || "/", "http://127.0.0.1")
    if (req.headers.host !== origin) return reply(404, "Not found")
    // Local static landing page for Magpie's url opener: Edge (if opened by Magpie) ONLY sees this page,
    // never touches xiaohuanxiong.com, and never opens a second Chrome window (keeper already launched Chrome).
    if (u.pathname === "/start") {
      return replyHtml(200, "<h2 style=\"margin:0 0 12px\">已为你打开 Chrome 登录窗口</h2><p style=\"margin:0;color:#94a3b8\">请切换到桌面上的 <b>Google Chrome</b> 窗口（标题为「登录账号 | 小浣熊」）完成短信登录。登录成功后它会自动关闭并返回 Magpie。<br><br>本标签页只是提示页，可以直接关闭。</p>")
    }
    if (u.pathname !== "/auth/callback") return reply(404, "Not found")
    if (req.method !== "GET") return reply(405, "Method not allowed")
    const q = u.searchParams
    if (q.getAll("state").length !== 1 || q.get("state") !== state) return reply(400, "回调不属于本次登录，请回到原授权页重试。")
    if (settled || received) return reply(409, "本次登录已结束或正在处理中，请勿重复提交。") /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    if (q.get("error")) {
      reply(400, "登录未获授权，请回到 Magpie 重新登录。")
      finish({ type: "failed", error: "商汤小浣熊授权被拒绝，请重新登录" })
      return
    }
    const code = q.get("code") || ""
    if (q.getAll("code").length !== 1 || !code || code.length > 4096) return reply(400, "回调缺少有效授权码，请回到原授权页重试。")
    received = true /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    __rSrSetLoginProxyCtxV341(__loginExchangeProxyV40 || "__DIRECT__")
    try {
      const tokens = await exchangeAuthCode(code, __loginExchangeProxyV40 || "__DIRECT__")
      if (settled) return reply(408, "登录已超时，请回到 Magpie 重新登录。")
      reply(200, "商汤小浣熊登录成功，正在返回 Magpie（本窗口即将自动关闭）。")
      logLine("pure v9 loopback code exchanged OK uid=" + (decodeJwtClaims(tokens.access)?.sub || ""))
      finish(await toSuccessAuth(tokens.access, tokens.refresh, { __via: "loopback" }, __loginExchangeProxyV40 || "__DIRECT__"))
    } catch (e) {
      reply(502, "登录未完成，请返回 Magpie 查看错误并重新登录。")
      logLine("pure v9 exchangeAuthCode failed: " + String(e?.message || e))
      finish({ type: "failed", error: e?.message ?? String(e) })
    }
  })
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  origin = "127.0.0.1:" + server.address().port
  url.searchParams.set("redirect", "http://" + origin + "/auth/callback")
  timer = setTimeout(() => {
    logLine("pure v9 login TIMEOUT")
    finish({ type: "failed", error: "商汤小浣熊登录超时（" + Math.round(timeoutMs / 60000) + " 分钟内未完成授权）" })
  }, timeoutMs)
  timer.unref?.()

  if (opts && opts.__signal) {
    try {
      if (opts.__signal.aborted) { __onAbortV91(); return { url: "", instructions: "", method: "auto", opened: true, callback: async () => done } }
      opts.__signal.addEventListener("abort", __onAbortV91, { once: true })
    } catch {}
  }

  const __phV9 = String(opts?.phone || process.env.RACCOON_LOGIN_PHONE || "").trim()
  const __mapV9 = __crReadMap()
  let __dirV9 = (__phV9 ? __raccoonPhoneKeysV1(__phV9).map(k => __mapV9.byPhone[k]?.profileDir).find(Boolean) : "") || process.env.RACCOON_CHROME_PROFILE_DIR || "" /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  if (!__dirV9) {
    __crFs.mkdirSync(__crProfilesRoot(), { recursive: true })
    const __pnV9 = "cs-" + new Date().toISOString().replace(/[-:T.Z]/g, "").slice(0, 14) + "-" + Math.floor(Math.random() * 900 + 100)
    __dirV9 = __crProfilesRoot() + "/" + __pnV9
  }
  __crFs.mkdirSync(__dirV9, { recursive: true })
  const __profNameV9 = __dirV9.replace(/[\\/]+$/, "").split(/[\\/]/).pop()
  let __proxyV9 = ""
  if (opts?.proxyUrl) __proxyV9 = opts.proxyUrl === "direct" ? "direct" : String(opts.proxyUrl)
  else __proxyV9 = __crPickProxy(opts, __phV9) || ""
  if (__proxyV9 === "direct") __proxyV9 = ""
  const __portV9 = __proxyV9 ? (Number((__proxyV9.match(/:(\d+)(?:\/.*)?$/) || [])[1]) || 0) : 0
  __crInfo = {
    noCdpV9: true,
    explicitProxy: !!(opts?.proxyUrl) || !!process.env.RACCOON_LOGIN_PROXY,
    dir: __dirV9,
    profileName: __profNameV9,
    engine: "chrome",
    ua: "chrome-native",
    size: [1280, 900],
    at: Date.now(),
    proxyPort: __portV9,
    direct: !__proxyV9,
    initialXhxSub: "",
    reservation: { resId: "", port: __portV9 || 0, proxyUrl: __proxyV9 || "" },
  }
  __loginExchangeProxyV40 = __proxyV9 || ""
  __rSrSetLoginProxyCtxV341(__proxyV9 || "__DIRECT__")
  const __loginUrlV9 = new URL(url.toString())
  __loginUrlV9.pathname = "/login"

  if (!settled) {
    // Single keeper process does sequential pre-clean -> launch -> Job-owned lifecycle. NO async race killer.
    const __exeV347 = __crChromeExePath()
    if (!__exeV347) { finish({ type: "failed", error: "未找到 Chrome 安装路径，请确认 Chrome 已安装" }); throw new Error("chrome executable not found") }
    keeper = __crSpawnKeeperV91(__exeV347, __dirV9, __proxyV9, __loginUrlV9.toString())
    if (!keeper || !keeper.ok) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
      logLine("pure v9.1 keeper spawn failed; direct Chrome fallback")
      try {
        const __argsFb = [`--user-data-dir=${__dirV9}`, "--no-first-run", "--no-default-browser-check"]
        if (__proxyV9) __argsFb.push(`--proxy-server=${__proxyV9}`)
        __argsFb.push(__loginUrlV9.toString())
        const __chFb = __cp347.spawn(__exeV347, __argsFb, { detached: true, stdio: "ignore" })
        __chFb.on("error", (eE) => { try { finish({ type: "failed", error: "Chrome 启动失败：" + (eE?.message || eE) }) } catch {} })
        __chFb.unref()
        keeper = { ok: true, pid: __chFb.pid || 0, close: () => { try { if (__chFb.pid) process.kill(__chFb.pid) } catch {} } }
      } catch (eFb) {
        finish({ type: "failed", error: "登录窗口启动失败：" + String(eFb?.message || eFb) })
      }
    }
    __crInfo.pid = 0
    __crInfo.alreadyPid = 0
    __crInfo.cdpReady = false
    logLine("pure native v9.1 (keeper Job, NO CDP): spawn keeper ok=" + keeper.ok + " profile=" + __profNameV9 + " proxy=" + (__proxyV9 || "DIRECT") + " url=/login+loopback")
    if (keeper.goneFile) {
      gonePoll.t = setInterval(() => {
        try { if (!settled && keeper && keeper.goneFile && __crFs.existsSync(keeper.goneFile)) { logLine("pure v9.1 Chrome window closed by user"); finish({ type: "failed", error: "登录窗口已关闭，本次登录未完成" }) } } catch {}
      }, 700)
      gonePoll.t.unref?.()
    }
  }

  return {
    __cancelV3: () => finish({ type: "failed", error: "已打开新的登录窗口，本次未完成的登录已自动取消" }),
    // Non-empty local URL: Magpie never drops the session, and any browser Magpie opens lands on our static local
    // hint page (/start), never on xiaohuanxiong.com.
    url: settled ? "" : ("http://" + origin + "/start"),
    instructions: "已在纯原生 Chrome 打开小浣熊登录页（无调试器、无脚本注入，独立环境 " + __profNameV9 + "，出口：" + (__loginExchangeProxyV40 ? "代理端口 " + __portV9 : "直连") + "）。如弹出其他浏览器的提示页直接关闭即可。请在 Chrome 里完成 4 步：①勾选协议并点「同意并继续」，再点「手机号登录」②输入手机号，亲手点「发送验证码」③输入验证码点「登录」④跳回授权页后点「确认授权」。完成后自动返回 Magpie 并关闭窗口。",
    method: "auto",
    opened: true,
    async callback(_ignored, cbCtx) {
      try {
        const sig = cbCtx && cbCtx.signal
        if (sig) {
          const onCbAbort = () => { logLine("pure v9.1 callback aborted by host signal (user cancelled)"); finish({ type: "failed", error: "已取消登录" }) }
          if (sig.aborted) { onCbAbort() }
          else {
            sig.addEventListener("abort", onCbAbort, { once: true })
            __cbSigCleanup = () => { try { sig.removeEventListener("abort", onCbAbort) } catch {} }
          }
        }
      } catch {}
      const r = await done
      try {
        if (r && r.type === "success") {
          delete r.__via
          __crRecordChromeAccount(__crInfo, r)
          try {
            if (typeof claimDesktopOnboardingGrant === "function" && r.access) {
              Promise.resolve(claimDesktopOnboardingGrant(r.access, __loginExchangeProxyV40 || "__DIRECT__")).catch(() => {}) /* raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch) */
            }
          } catch {}
        } else {
          if (__crInfo?.reservation?.resId) __rSrReleaseLoginV40(__crInfo)
        }
      } catch {}
      return r
    },
  }
}

async function __browserSignInImplV2(timeoutMs = 10 * 60 * 1000, opts = {}) {
  if (__crNoCdpV9Enabled()) return await __browserSignInImplPureV9(timeoutMs, opts) // raccoon no-cdp pure native login v9 (local patch)
  // raccoon chrome login persistent profile v1 (local patch)
// Legacy watchdog marker compatibility (Chrome login replaces the Camoufox/firefox login body; these strings are kept so patch-watchdog sees 0 missing and never re-runs the legacy Camoufox chain):
// raccoon independent firefox profile login v1 (local patch)
// raccoon camoufox cookie-poll login + card open-browser/checkin buttons v1 (local patch)
  // Main path: official desktop loopback authorization_code -> exchangeAuthCode (real access+refresh).
  // Browser: real Google Chrome (Camoufox's WebGL context loss breaks Aliyun captcha); per-account persistent profile;
  // all browser traffic (pages, APIs, captcha) through one proxy exit (or DIRECT), token exchange on the same exit.
  const state = randomBytes(32).toString("hex")
  const url = new URL(buildAuthorizeUrl(state))
  url.searchParams.set("desktop_callback", "loopback")
  url.searchParams.set("lang", "zh")
  let complete, timer, origin, received = false, settled = false, pollTimer = null, cdp = null
  let __loginExchangeProxyV40 = ""
  let __crInfo = null
  let lastDiag = []
  const logLine = (m) => { try { __crFs.appendFileSync(__crLoginLogPath(), new Date().toISOString() + " " + m + "\n") } catch {} }
  const done = new Promise((resolve) => { complete = resolve })
  const closeCdpLater = () => {
    const c = cdp
    cdp = null
    if (!c) return
    setTimeout(() => { try { c.close(false) } catch {} }, 3000).unref?.()
  }
  const finish = (result) => {
    if (settled) return
    settled = true
    __rSrSetLoginProxyCtxV341("")
    clearTimeout(timer)
    if (pollTimer) clearInterval(pollTimer)
    try { if (__crInfo?.reservation?.resId) __rSrReleaseLoginV40(__crInfo); else if (__ffInfo?.reservation?.resId) __rSrReleaseLoginV40(__ffInfo) } catch {}
    closeCdpLater()
    complete(result)
    try { server.close(); server.closeIdleConnections?.() } catch {}
  }
  const server = createServer(async (req, res) => {
    const reply = (status, text) => {
      res.writeHead(status, {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'none'",
      })
      res.end(text)
    }
    const u = new URL(req.url || "/", "http://127.0.0.1")
    if (req.headers.host !== origin || u.pathname !== "/auth/callback") return reply(404, "Not found")
    if (req.method !== "GET") return reply(405, "Method not allowed")
    const q = u.searchParams
    if (q.getAll("state").length !== 1 || q.get("state") !== state) return reply(400, "回调不属于本次登录，请回到原授权页重试。")
    if (settled || received) return reply(409, "本次回调已经处理，请回到 Magpie 查看结果。")
    if (q.get("error")) {
      reply(400, "登录未获授权，请回到 Magpie 重新登录。")
      finish({ type: "failed", error: "商汤小浣熊授权被拒绝，请重新登录" })
      return
    }
    const code = q.get("code") || ""
    if (q.getAll("code").length !== 1 || !code || code.length > 4096) return reply(400, "回调缺少有效授权码，请回到原授权页重试。")
    received = true
    __rSrSetLoginProxyCtxV341(__loginExchangeProxyV40 || "__DIRECT__")
    try {
      const tokens = await exchangeAuthCode(code, __loginExchangeProxyV40 || "__DIRECT__")
      if (settled) return reply(408, "登录已超时，请回到 Magpie 重新登录。")
      reply(200, "商汤小浣熊登录成功，正在返回 Magpie（本页稍后将自动关闭）。")
      logLine("loopback code exchanged OK uid=" + (decodeJwtClaims(tokens.access)?.sub || ""))
      finish(await toSuccessAuth(tokens.access, tokens.refresh, { __via: "loopback" }, __loginExchangeProxyV40 || undefined))
    } catch (e) {
      reply(502, "登录未完成，请返回 Magpie 查看错误并重新登录。")
      logLine("exchangeAuthCode failed: " + String(e?.message || e))
      finish({ type: "failed", error: e?.message ?? String(e) })
    }
  })
  await new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", resolve)
  })
  origin = "127.0.0.1:" + server.address().port
  url.searchParams.set("redirect", "http://" + origin + "/auth/callback")
  timer = setTimeout(() => {
    const extra = lastDiag.length ? "；页面最近报错: " + lastDiag.slice(-3).join(" | ") : ""
    const hintV3 = /captcha_token invalid/.test(extra) ? "；该报错多为出口IP信誉问题：请用第4登录项把代理端口填 direct（家宽直连）或 18326（台湾住宅）重试，或在登录页切「微信扫码」" : "" // raccoon pipe cdp login v3 (local patch)
    logLine("login TIMEOUT" + extra + hintV3)
    finish({ type: "failed", error: "商汤小浣熊登录超时（" + Math.round(timeoutMs / 60000) + " 分钟内未完成授权）" + extra + hintV3 })
  }, timeoutMs)
  timer.unref?.()

  const useChrome = (process.env.RACCOON_LOGIN_BROWSER || "chrome").toLowerCase() !== "camoufox"
  let __ffInfo = null
  if (useChrome) {
    __crInfo = await __launchRaccoonChromeProfile(url.toString(), opts)
    if (__crInfo && __crInfo.dir) {
      __loginExchangeProxyV40 = __crInfo.direct ? "" : (__crInfo.reservation?.proxyUrl || "")
      __rSrSetLoginProxyCtxV341(__loginExchangeProxyV40 || "__DIRECT__")
      logLine("launched Chrome profile=" + __crInfo.profileName + " proxy=" + (__loginExchangeProxyV40 || "DIRECT"))
      const dp = __crInfo.debugPort
      const initialSub = __crInfo.initialXhxSub || ""
      if (__crInfo.pipeChild) { // raccoon pipe cdp login v3 (local patch)
        cdp = await __crConnectPipeV3(__crInfo.pipeChild, __crInfo.pid, 15000, __crInfo?._keepTargetId).catch((e) => { logLine("CDP pipe connect failed: " + (e?.message || e)); return null })
      } else if (dp) {
        cdp = await __crConnectCdp(dp, 15000, __crInfo?._keepTargetId).catch((e) => { logLine("CDP connect failed: " + (e?.message || e)); return null })
      }
      if (cdp) {
        const seenConsole = new Set()
        // raccoon login network diagnostics v1 (local patch)
        const __ndReqs = new Map()
        const __ndLogged = new Set()
        const __ndRedact = (t) => String(t || "").replace(/(1[3-9]\d)\d{4}(\d{4})/g, "$1****$2").replace(/eyJ[A-Za-z0-9_-]{10,}[A-Za-z0-9._-]*/g, "<jwt>").slice(0, 220)
        cdp.send("Network.enable", {}, 8000).catch(() => {})
        // raccoon bare-fingerprint sms fix v7 (local patch): trusted input warm-up so FeiLin behavior telemetry is non-empty
        if (process.env.RACCOON_LOGIN_WARMUP !== "0") {
          (async () => {
            try {
              await cdp.send("Page.bringToFront", {}, 3000).catch(() => {})
              for (let i = 0; i < 12; i++) {
                const x = 180 + i * 42 + (i % 3) * 9
                const y = 240 + i * 21 + (i % 2) * 6
                await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y, button: "none", buttons: 0 }, 2000).catch(() => {})
                await new Promise(r => setTimeout(r, 45 + (i % 4) * 22))
              }
              logLine("warmup v7: trusted mouse path dispatched")
            } catch {}
          })()
        }
        // raccoon qr-first login v6 (local patch): WeChat QR needs no captcha; auto-open it, keep SMS tab usable
        if (process.env.RACCOON_LOGIN_QR_AUTO === "1") { // raccoon sms-first + paced retry v8 (local patch): SMS-first by default
          const __qrSrcV6 = "(" + function () {
            try {
              if (window.__racQrV6) return
              window.__racQrV6 = true
              var findBtn = function (txt) { return Array.prototype.find.call(document.querySelectorAll("button"), function (b) { return (b.innerText || "").trim().indexOf(txt) >= 0 }) }
              var qrShown = function () {
                if (document.querySelector('.auth-qr-code, img[src^="data:image"], canvas')) return true
                return Array.prototype.some.call(document.querySelectorAll("svg"), function (s) { var d = s.querySelector("path"); return !!(d && (d.getAttribute("d") || "").length > 500) })
              }
              var tick = function () {
                try {
                  // consent is a radix button[role=checkbox], not an <input>
                  Array.prototype.forEach.call(document.querySelectorAll('button[role="checkbox"], input[type="checkbox"]'), function (c) {
                    if (c.tagName === "INPUT") { if (!c.checked) c.click() }
                    else if (c.getAttribute("aria-checked") !== "true") c.click()
                  })
                  var agree = findBtn("同意并继续")
                  if (agree && !agree.disabled && agree.offsetParent) { agree.click(); return }
                  if (!qrShown()) {
                    var qrTab = findBtn("微信扫码")
                    if (qrTab && !qrTab.disabled) qrTab.click()
                  } else if (/过期|失效/.test(document.body.innerText || "")) {
                    var refresh = findBtn("刷新") || findBtn("重新加载") || findBtn("点击刷新")
                    if (refresh && !refresh.disabled && refresh.offsetParent) refresh.click()
                  }
                } catch (e) {}
              }
              tick()
              var iv = setInterval(tick, 2000)
              setTimeout(function () { clearInterval(iv) }, 9 * 60 * 1000)
            } catch (e) {}
          } + ")()"
          setTimeout(() => {
            cdp.send("Runtime.evaluate", { expression: __qrSrcV6, returnByValue: true }, 8000)
              .then(() => logLine("qr-first v6: WeChat QR tab auto-open requested (scan with WeChat; SMS tab still available)"))
              .catch((e) => logLine("qr-first v6 kick failed: " + (e?.message || e)))
          }, 2500).unref?.()
          setTimeout(() => {
            cdp.send("Runtime.evaluate", { expression: "!!document.querySelector('.auth-qr-code, img[src^=\"data:image\"], canvas') || [...document.querySelectorAll('svg')].some(s => { const d = s.querySelector('path'); return !!(d && (d.getAttribute('d') || '').length > 500) })", returnByValue: true }, 5000)
              .then((r) => { if (r?.result?.value) logLine("qr-first v6: QR code displayed, waiting for WeChat scan") })
              .catch(() => {})
          }, 9000).unref?.()
        }
        // raccoon sms-first + paced retry v8 (local patch): SMS-first assist — open phone tab, prefill, pace retries, surface slider
        if (process.env.RACCOON_LOGIN_QR_AUTO !== "1") {
          const __smsSrcV8 = "(" + function () {
            try {
              if (window.__racSmsV8) return
              window.__racSmsV8 = true
              var lastAttempt = 0
              var hardRejects = 0
              var findBtn = function (re) { return Array.prototype.find.call(document.querySelectorAll("button"), function (b) { return re.test((b.innerText || "").trim()) && b.offsetParent }) }
              var fillPhone = function () {
                try {
                  var ph = window.__racSmsPhoneV8
                  if (!ph) return
                  var inp = document.querySelector('input[type="tel"], input#login-identifier, input[name="phone"]')
                  if (inp && inp.value !== ph) {
                    var st = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set
                    st.call(inp, ph)
                    inp.dispatchEvent(new Event("input", { bubbles: true }))
                  }
                } catch (e) {}
              }
              var stage = 0
              var tick = function () {
                try {
                  document.querySelectorAll('button[role="checkbox"]').forEach(function (c) { if (c.getAttribute("aria-checked") !== "true" && c.offsetParent) c.click() })
                  var tel = document.querySelector('input[type="tel"]')
                  var onSms = !!(tel && tel.offsetHeight > 0 && getComputedStyle(tel).visibility !== "hidden")
                  if (!onSms) {
                    var agree = findBtn(/同意并继续/)
                    if (agree && !agree.disabled) { agree.click(); stage = 1; return }
                    if (stage >= 1) { var smsTab = findBtn(/手机号登录/); if (smsTab) smsTab.click() }
                    return
                  }
                  var agree2 = findBtn(/同意并继续/)
                  if (agree2 && !agree2.disabled) { agree2.click(); return }
                  fillPhone()
                  var slider = document.querySelector('#aliyunCaptcha-window-popup')
                  if (slider && slider.offsetHeight > 0) {
                    window.__racSmsSliderV8 = Date.now()
                    return // human slides; do not auto-click anything
                  }
                  // manual-send only: auto-clicking burns device reputation and fires real SMS without human timing
                  var __autoSend = false
                  try { __autoSend = !!window.__racAutoSendV8 } catch (e) {}
                  var send = findBtn(/发送验证码|获取验证码|重新发送/)
                  if (__autoSend && send && !send.disabled) {
                    var now = Date.now()
                    var gap = hardRejects > 0 ? 60000 : 15000
                    if (now - lastAttempt >= gap) { lastAttempt = now; send.click() }
                  }
                } catch (e) {}
              }
              // count hard rejects from the site's own toast
              var obs = new MutationObserver(function () {
                try { if (/暂时无法完成登录/.test(document.body.innerText || "")) hardRejects++ } catch (e) {}
              })
              obs.observe(document.body, { childList: true, subtree: true, characterData: true })
              tick()
              var iv = setInterval(tick, 3000)
              setTimeout(function () { clearInterval(iv); try { obs.disconnect() } catch (e) {} }, 9 * 60 * 1000)
            } catch (e) {}
          } + ")()"
          setTimeout(() => {
            const ph = String(opts?.phone || process.env.RACCOON_LOGIN_PHONE || "").trim()
            const pre = ph ? "window.__racSmsPhoneV8 = " + JSON.stringify(ph) + ";" : ""
            cdp.send("Runtime.evaluate", { expression: pre + __smsSrcV8, returnByValue: true }, 8000)
              .then(() => logLine("sms-first v8: phone tab assist active" + (ph ? " (phone prefilled)" : "")))
              .catch((e) => logLine("sms-first v8 kick failed: " + (e?.message || e)))
          }, 2500).unref?.()
          // surface slider to the owner: poll for popup visibility, bring window to front once
          let __sliderSurfacedV8 = false
          const __sliderPollV8 = setInterval(() => {
            if (__sliderSurfacedV8 || settled) { clearInterval(__sliderPollV8); return }
            cdp.send("Runtime.evaluate", { expression: "(() => { const p = document.querySelector('#aliyunCaptcha-window-popup'); return !!(p && p.offsetHeight > 0) })()", returnByValue: true }, 5000)
              .then((r) => {
                if (r?.result?.value && !__sliderSurfacedV8) {
                  __sliderSurfacedV8 = true
                  cdp.send("Page.bringToFront", {}, 3000).catch(() => {})
                  logLine("sms-first v8: SLIDING challenge visible — owner action needed (drag the slider)")
                }
              }).catch(() => {})
          }, 4000)
          __sliderPollV8.unref?.()
        }
        cdp.onEvent = (msg) => {
          try {
            if (msg.method === "Network.requestWillBeSent") {
              const u = String(msg.params?.request?.url || "")
              if (u.includes("xiaohuanxiong.com/api/")) {
                __ndReqs.set(msg.params.requestId, { url: u, method: msg.params?.request?.method || "" })
                if (__ndReqs.size > 80) __ndReqs.delete(__ndReqs.keys().next().value)
              }
            }
            if (msg.method === "Network.responseReceived") {
              const rid = msg.params?.requestId
              const rec = __ndReqs.get(rid)
              const u = String(msg.params?.response?.url || rec?.url || "")
              if (u.includes("xiaohuanxiong.com/api/")) {
                const status = Number(msg.params?.response?.status || 0)
                const urlPath = u.split("?")[0].replace(/^https?:\/\/[^/]+/, "")
                const key = rid + ":" + status
                if (!__ndLogged.has(key)) {
                  __ndLogged.add(key)
                  if (__ndLogged.size > 120) __ndLogged.delete(__ndLogged.keys().next().value)
                  setTimeout(async () => {
                    try {
                      const rb = await cdp.send("Network.getResponseBody", { requestId: rid }, 8000)
                      let body = String(rb?.body || "")
                      if (rb?.base64Encoded) body = Buffer.from(body, "base64").toString("utf8")
                      let j = null
                      try { j = JSON.parse(body) } catch {}
                      const code = j?.code ?? j?.error_code ?? ""
                      const message = __ndRedact(j?.message ?? j?.error ?? "")
                      const details = j?.details ? __ndRedact(JSON.stringify(j.details)) : ""
                      const reqid = String(j?.request_id || j?.requestId || "").slice(0, 80)
                      const bad = status >= 400 || (code !== "" && code !== 0 && code !== 200 && code !== "0" && code !== "200")
                      logLine("netdiag " + (rec?.method || "GET") + " " + urlPath + " HTTP " + status + " code=" + code + (bad ? " msg=" + message : " OK") + (details ? " details=" + details : "") + (reqid ? " req=" + reqid : ""))
                    } catch {}
                  }, 350)
                }
              }
            }
            if (msg.method === "Runtime.consoleAPICalled") {
              const txt = (msg.params?.args || []).map(a => a?.value ?? a?.description ?? "").join(" ")
              if (txt.includes("[website login]")) {
                const clean = txt.replace(/^\[website login\]\s*/, "").trim().slice(0, 200)
                if (clean && !seenConsole.has(clean)) {
                  seenConsole.add(clean)
                  lastDiag.push(clean)
                  if (lastDiag.length > 8) lastDiag.shift()
                  logLine("page [website login]: " + clean)
                }
              }
            }
          } catch {}
        }
        // Cookie fallback via CDP: only a NEW xhx_token (not already there when window opened), verified real account, never visitor
        let pollingBusy = false
        pollTimer = setInterval(async () => {
          if (settled || received || pollingBusy || !cdp) return
          pollingBusy = true
          try {
            const r = await cdp.send("Network.getAllCookies", {}, 8000)
            const cookies = r?.cookies || []
            const ck = cookies.find(c => c.name === "xhx_token" && String(c.domain || "").includes("xiaohuanxiong.com") && c.value)
            if (!ck) { pollingBusy = false; return }
            const tok = String(ck.value).replace(/^Bearer\s+/i, "")
            const cl = decodeJwtClaims(tok)
            if (!cl || cl.iss !== "xiaohuanxiong.com/iam" || cl.owner_type === "visitors" || !cl.sub) { pollingBusy = false; return }
            if (Number(cl.exp || 0) * 1000 <= Date.now() + 120000) { pollingBusy = false; return }
            if (initialSub && cl.sub === initialSub) { pollingBusy = false; return }
            received = true
            __rSrSetLoginProxyCtxV341(__loginExchangeProxyV40 || "__DIRECT__")
            try {
              const vr = await fetch(mainOrigin() + "/api/web/auth/v1/user_info", {
                headers: officialControlHeaders(tok, { Accept: "application/json" }),
                signal: AbortSignal.timeout(15000),
              })
              const vj = await vr.json().catch(() => null)
              const hasAcct = vj && typeof vj === "object" && (vj.data?.phone || vj.data?.code_identity || vj.data?.platform_user_id || vj.phone || vj.code_identity || vj.platform_user_id)
              if (!vr.ok || !hasAcct) {
                logLine("cookie token failed user_info check status=" + vr.status)
                received = false
                pollingBusy = false
                return
              }
              // Browser-issued xhx_token doubles as its refresh token (plugins#2827: refresh token is its access token)
              const auth = await toSuccessAuth(tok, tok)
              if (settled) { pollingBusy = false; return }
              logLine("cookie fallback accepted uid=" + cl.sub + " (xhx_token used as refresh)")
              finish(auth)
            } catch (e) {
              logLine("cookie fallback check error: " + String(e?.message || e))
              received = false
            }
          } catch {}
          pollingBusy = false
        }, 2500)
        pollTimer.unref?.()
      }
    } else {
      logLine("Chrome launcher failed; falling back to Camoufox/Firefox")
      __ffInfo = __launchRaccoonFirefoxProfile(url.toString())
      __loginExchangeProxyV40 = __ffInfo?.reservation?.proxyUrl || ""
    }
  } else {
    __ffInfo = __launchRaccoonFirefoxProfile(url.toString())
    __loginExchangeProxyV40 = __ffInfo?.reservation?.proxyUrl || ""
    if (__ffInfo && __ffInfo.dir) {
      // Camoufox explicit opt-in (RACCOON_LOGIN_BROWSER=camoufox): visitor-filtered token fallback
      pollTimer = setInterval(() => {
        if (settled || received) return
        try {
          const ckPath = __ffInfo.dir + "/cookies.sqlite"
          try { if (!statSync(ckPath).isFile()) return } catch { return }
          const snap = __ffInfo.dir + "/.ck-snap-" + process.pid + ".sqlite"
          const F = __crFs
          try { F.copyFileSync(ckPath, snap) } catch { return }
          let buf
          try { buf = F.readFileSync(snap) } catch { try { F.unlinkSync(snap) } catch {}; return }
          try { F.unlinkSync(snap) } catch {}
          try { buf = Buffer.concat([buf, F.readFileSync(ckPath + "-wal")]) } catch {}
          const rawHits = buf.toString("latin1").match(/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_\-]{30,}\.[A-Za-z0-9_\-]{20,}/g) || []
          const seen = new Set()
          for (const tok of rawHits) {
            if (seen.has(tok)) continue
            seen.add(tok)
            try {
              const part = tok.split(".")[1] || ""
              const cl = JSON.parse(Buffer.from(part + "=".repeat((4 - part.length % 4) % 4), "base64").toString("utf8"))
              if (!cl || cl.iss !== "xiaohuanxiong.com/iam" || cl.owner_type === "visitors" || !cl.sub) continue
              if (Number(cl.exp || 0) * 1000 <= Date.now() + 120000) continue
              received = true
              __rSrSetLoginProxyCtxV341(__loginExchangeProxyV40 || "__DIRECT__")
              Promise.resolve(toSuccessAuth(tok, tok)).then((auth) => {
                if (settled) return
                if (auth && auth.type === "success") finish(auth)
                else received = false
              }).catch(() => { received = false })
              break
            } catch {}
          }
        } catch {}
      }, 2000)
      pollTimer.unref?.()
    }
  }
  if (!__crInfo && !__ffInfo) {
    logLine("Chrome and fallback browser launch both failed; refusing to hand external URL to default browser/Edge");
    return { type: "failed", error: "独立 Google Chrome 启动失败，已拒绝回退到默认浏览器（Edge）以防账号串号，请重试登录" };
  }
  return {
    __cancelV3: () => finish({ type: "failed", error: "已打开新的登录窗口，本次未完成的登录已自动取消" }),
    url: (__crInfo || __ffInfo) ? url.toString() : "",
    instructions: __crInfo
      ? ("已在 Chrome 打开小浣熊登录页（账号独立固定环境 " + __crInfo.profileName + "，出口：" + (__loginExchangeProxyV40 ? "代理端口 " + __crInfo.proxyPort : "直连") + "）。完成短信/扫码或微信授权后会自动回调返回 Magpie，无需手动粘贴链接。若页面报错，超时时会附上页面真实错误码。")
      : __ffInfo
        ? "已打开独立指纹浏览器窗口，完成登录授权后自动返回。"
        : "请在你自己的浏览器完成商汤小浣熊登录授权。",
    method: "auto",
    opened: !!(__crInfo || __ffInfo),
    async callback() {
      const r = await done
      try {
        if (r && r.type === "success") {
          delete r.__via
          if (__crInfo) __crRecordChromeAccount(__crInfo, r)
          else if (__ffInfo) { __rSrCommitLoginV40(__ffInfo, r); __recordFirefoxProfileAccount(__ffInfo, r) }
          try {
            if (typeof claimDesktopOnboardingGrant === "function" && r.access) {
              Promise.resolve(claimDesktopOnboardingGrant(r.access, __loginExchangeProxyV40 || undefined)).catch(() => {}) /* raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch) */
            }
          } catch {}
        } else {
          if (__crInfo?.reservation?.resId) __rSrReleaseLoginV40(__crInfo)
          else if (__ffInfo) __rSrReleaseLoginV40(__ffInfo)
        }
      } catch {}
      return r
    },
  }
}

function manualSignIn() {
  const state = randomUUID()
  const url = buildAuthorizeUrl(state)
  return {
    url,
    instructions:
      "在浏览器完成商汤小浣熊登录后，复制地址栏或弹窗跳转的 office-raccoon://auth/callback?code=... 链接粘贴到下方（也支持直接粘贴 JWT access_token）：",
    method: "code",
    async callback(input) {
      try {
        const parsed = parseCallbackInput(input, state)
        const __pxM345 = __raccoonAllDirectV5() ? "" : (process.env.RACCOON_LOGIN_PROXY || "") /* raccoon antirisk v3.4.5 round2 seal (local patch) */
        const tokens = parsed.direct ? parsed.direct : await exchangeAuthCode(parsed.code, __pxM345 || undefined)
        return await toSuccessAuth(tokens.access, tokens.refresh, {}, __pxM345)
      } catch (e) {
        return { type: "failed", error: e?.message ?? String(e) }
      }
    },
  }
}

function desktopSignIn() {
  return {
    url: "",
    instructions: "直接复用本机商汤小浣熊客户端的实时登录态（只读，不写入桌面端文件）。",
    method: "auto",
    async callback() {
      // A new seat takes the account the app holds now, and its token, and
      // keeps them on its own record: the app is signed in to one account at
      // a time and drops the previous one's token as soon as it rotates off
      // disk. Only the app's own account is offered here, so a seat is never
      // quietly handed some other account's credentials.
      const d = readDesktopAuth()
      if (!d) {
        return {
          type: "failed",
          error: `未检测到本机商汤小浣熊登录态（已查找 ${desktopAuthCandidates().join("、")}）`,
        }
      }
      if (isStale(d, EARLY_MS)) {
        return { type: "failed", error: "商汤小浣熊桌面端登录态已过期，请先打开商汤小浣熊客户端重新登录" }
      }
      // the app's own token reads the phone too, so a seat added here is named
      // like one signed in through the browser
      const phone = await accountPhoneOf(d.access)
      return {
        type: "success",
        access: d.access,
        refresh: "",
        expires: d.expires,
        source: "desktop",
        accountId: d.name || PROVIDER_NAME,
        ...(phone ? { phone, cardName: phone } : {}),
        uid: d.uid || "",
      }
    },
  }
}

// raccoon session-role isolation 1.0.5 (local patch)
// ---- conversation identity --------------------------------------------------
//
// Raccoon's own desktop client names every chat request by its conversation and
// its turn: X-RACCOON-Session-ID stays the same across a conversation, and
// X-RACCOON-Turn-ID is new for each message the user sends. The session comes
// from the host through the chat.headers hook (magpie and OpenCode 1.x) or a
// session header magpie already sends; when the host names none, it is derived
// from the account and the conversation's first user message, which later turns
// repeat.

const RACCOON_SESSION_HEADER = "x-magpie-raccoon-session"
const INBOUND_SESSION_HEADERS = [
  RACCOON_SESSION_HEADER,
  "x-magpie-session",
  "x-opencode-session",
  "x-session-id",
  "session_id",
  "session-id",
  "x-session-affinity",
  "x-conversation-id",
]

// uuidish is a version 4 UUID made of a hash's first 16 bytes, the shape the
// desktop client's ids have.
function uuidish(seed) {
  const b = Buffer.from(createHash("sha256").update(seed).digest().subarray(0, 16))
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  const h = b.toString("hex")
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`
}

function textOfContent(content) {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  return content.map((part) => (typeof part?.text === "string" ? part.text : "")).join("")
}

function sessionFromHeaders(headers) {
  try {
    const h = new Headers(headers ?? {})
    for (const name of INBOUND_SESSION_HEADERS) {
      const value = String(h.get(name) ?? "").trim()
      // magpie's synthetic session (a hash of the first user message) names no
      // conversation: it is skipped, as the built-in clients skip it.
      if (value && !/^magpie-[0-9a-f]{24}$/.test(value)) return value.slice(0, 128)
    }
  } catch {}
  return ""
}

function firstUserText(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : []
  return textOfContent(messages.find((message) => message?.role === "user")?.content).trim()
}

// sessionFor is the conversation id one request goes out under: the session the
// host names, or, when it names none, one derived from the account and the
// conversation's first user message so every turn of that conversation reuses
// the same id.
function sessionFor(headers, body, account) {
  const host = sessionFromHeaders(headers)
  if (host) return host
  // 无真实会话头时每次请求独立会话 ID：上游为全量 messages 无状态接口，随机 ID 不丢上下文但杜绝两个首句相同的会话共用 X-Session-ID 并发串台
  return derivedSessionOf(`${account || "anon"}\0req\0${crypto.randomUUID()}`)
}

// derivedSessionOf names a conversation the host gave no session for, in the
// plain UUID shape the desktop client's fallback session id has.
function derivedSessionOf(stamp) {
  return uuidish(`raccoon-session|${stamp}`)
}

// conversationStamp is what a conversation's session id is derived from when
// the host names none: the account and the first user message every later turn
// repeats.
function conversationStamp(body, account) { // conversationStamp includes system head
  const first = firstUserText(body)
  if (!account || !first) return ""
  let sysHead = ""
  try {
    const sys = (Array.isArray(body?.messages) ? body.messages : []).find((m) => m && m.role === "system")
    if (sys) sysHead = String(typeof sys.content === "string" ? sys.content : JSON.stringify(sys.content || "")).slice(0, 300)
  } catch {}
  return `${account}\0${first}` // raccoon antirisk v3.4.3 pool & session isolation seal (local patch): stable session id (no volatile sysHead)
}

// turnOf is the message a request answers: the user messages count, so the
// tool-call steps of one turn share an id and the next message the user sends
// gets a new one. The shape is the desktop client's fallback,
// <session>-turn-<n>, used when the host sends no turn id.
function turnOf(session, body) {
  const messages = Array.isArray(body?.messages) ? body.messages : []
  const users = messages.filter((message) => message?.role === "user")
  if (!users.length) return ""
  return `${session}-turn-${users.length}`
}

// ---- Plugin export ----------------------------------------------------------

const __RaccoonAuthPluginInner = async ({ client, magpie } = {}) => {
  const saveAuth = async (next) => { /* raccoon antirisk v3.4.4 final seal (local patch) */ /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    try {
      const nUid = String(next?.uid || (next?.access ? (decodeJwtClaims(next.access) || {}).sub : "") || "")
      const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
      const fp = cfgDir + "/plugin-auth.json"
      const raw0 = JSON.parse(readFileSync(fp, "utf8")) || {}
      const rawUid = (v) => { try { return String(v?.uid || (v?.access ? decodeJwtClaims(v.access)?.sub : "") || "") } catch { return String(v?.uid || "") } }
      const keys = []
      for (const [k, v] of Object.entries(raw0)) {
        if (!v || typeof v !== "object" || !v.access) continue
        const ku = rawUid(v)
        if (nUid && ku === nUid) keys.push(k)
        else if (!nUid && next?.refresh && v.refresh === next.refresh) keys.push(k)
      }
      if (keys.length) {
        await __v347UpdateAuthSlots(fp, (cur) => {
          for (const k of keys) {
            if (cur[k] && typeof cur[k] === "object") {
              cur[k] = { ...cur[k], onboardingSettled: next?.onboardingSettled !== undefined ? next.onboardingSettled : cur[k].onboardingSettled, phone: cur[k].phone || next?.phone }
            }
          }
          return cur
        })
      }
    } catch {}
  }

  return {
    // the conversation a request belongs to, for the loader's fetch to name
    // its session and turn with
    "chat.headers": async (input, output) => {
      const id = input?.model?.providerID ?? input?.provider?.info?.id
      if (id !== PROVIDER_ID || !input?.sessionID || !output?.headers) return
      const session = String(input.sessionID).trim()
      if (!session || /^magpie-[0-9a-f]{24}$/.test(session)) return
      output.headers[RACCOON_SESSION_HEADER] = session.slice(0, 128)
    },
    config: async (config) => {
      config.provider ??= {}
      const was = config.provider[PROVIDER_ID] ?? {}
      config.provider[PROVIDER_ID] = {
        name: PROVIDER_NAME,
        npm: NPM,
        api: llmBase(),
        ...was,
        models: { ...configModels(), ...(was.models ?? {}) },
      }
    },
    provider: {
      id: PROVIDER_ID,
      async models(provider, { auth, refresh } = {}) {
        try {
          let token = ""
          let accountKey = ""
          if (auth?.type === "oauth" && (auth.access || auth.source === "desktop")) {
            const { a } = await currentAuth(client, auth)
            token = a.access
            accountKey = accountKeyOf(a)
          }
          // the user's own refresh asks the vendor again, as it does of every
          // plugin that reads it (`refresh: true` beside `auth`)
          const ms = await fetchLiveModels(token, accountKey, { refresh: refresh === true })
          if (!ms.length) return fellBack(provider.models)
          return listedModels(provider, ms, await settled())
        } catch {
          // the defaults aren't this account's list: magpie keeps the one
          // it read last, or takes the account to serve every model
          return fellBack(provider.models)
        }
      },
    },
    auth: {
      provider: PROVIDER_ID,
      refreshLead: LEAD_MS,
      async refresh(auth) {
        if (auth?.type !== "oauth" || !auth.access || auth.source === "desktop") return undefined
        if (!auth.refresh) {
          const __cTokV2 = __rV2ProfileXhxToken(auth.uid || "")
          if (__cTokV2) {
            const __cExpV2 = jwtExpiryMs(__cTokV2)
            if (__cExpV2 > Date.now() + 3600000) {
              return { access: __cTokV2, refresh: "", expires: __cExpV2, ...(auth.uid ? { uid: auth.uid } : {}), ...(auth.phone ? { phone: auth.phone, cardName: auth.cardName || auth.phone } : {}) }
            }
          }
          return undefined
        }
        const { a, didRenew } = await currentAuth(client, auth, true, { host: true })
        // handed to magpie, which saves what this gives (plugins#1909)
        unsaved.delete(auth.refresh)
        if (!didRenew) return undefined
        // An account stored by an older version was named by `Raccoon-pu-…`;
        // its renewal is where the phone can still be read and put on the card.
        const phone = await accountPhoneOf(a.access)
        return {
          access: a.access,
          refresh: a.refresh,
          expires: a.expires,
          ...(a.uid ? { uid: a.uid } : {}),
          ...(a.name ? { name: a.name } : {}),
          ...(phone ? { phone, cardName: phone } : {}),
        }
      },
      async loader(getAuth) {
        const auth = await getAuth()
        if (auth?.type !== "oauth") return {}
        return {
          baseURL: llmBase(),
          apiKey: "raccoon",
          async fetch(input, init = {}) {
            const req = input instanceof Request ? input : null
            let bodyText = init?.body
            if (bodyText === undefined && req) bodyText = await req.clone().text()
            let parsedBody = null
            try {
              parsedBody = typeof bodyText === "string" ? JSON.parse(bodyText) : null
            } catch {}
            const requestedModel = typeof parsedBody?.model === "string" ? parsedBody.model : ""
            // magpie#7668: direct probes saw SenseNova 6.8 Flash reject
            // a replayed `reasoning` alias on stream and non-stream chat, with
            // equal/different values, and on any message role — but that is
            // what the probes saw, not what this code does. Only an assistant
            // turn carrying both `reasoning` and `reasoning_content` is
            // rewritten below; a lone `reasoning` is real reasoning text and
            // is left intact, and user/tool turns are never touched. Magpie
            // core keeps `reasoning_content` and drops only `reasoning`, so
            // the reasoning text survives. Exact ids measured with that 400;
            // an id-parts test would also match never-measured ids.
            const modelName = String(requestedModel).split("/").pop() || ""
            const inScope = FLASH68_RACCOON_IDS.has(modelName.toLowerCase())
            let chatPath = false
            try {
              chatPath = new URL(req?.url ?? String(input), "http://localhost").pathname.endsWith("/chat/completions")
            } catch {}
            if (!chatPath && parsedBody === null) {
              // Non-chat request via loader (e.g. /model_catalog): send ONCE with official non-chat headers (no chat session headers, no Content-Length:0 duplicate).
              try {
                const __credNC = await getAuth().catch(() => null)
                const __tokNC = __credNC?.access || ""
                const __methodNC = String(init?.method || (req && req.method) || "GET").toUpperCase()
                const __bodyNCPresent = init?.body !== undefined || (!!req && __methodNC !== "GET" && __methodNC !== "HEAD" && !!req.body)
                const __hdrsNC = __rSrCleanCtrlFetchHeadersV34(init?.headers || (req ? req.headers : undefined), __methodNC, __bodyNCPresent, __tokNC)
                const __initNC = { method: __methodNC, headers: __hdrsNC, signal: init?.signal || (req ? req.signal : undefined) }
                if (__bodyNCPresent) { __initNC.body = init?.body !== undefined ? init.body : req.body; if (typeof __initNC.body !== "string") __initNC.duplex = "half" }
                // raccoon antirisk v3.3 final root seal (local patch)
                if (process.versions.bun && __raccoonAllDirectV5()) __initNC.proxy = "" /* raccoon antirisk v3.4.4 final seal (local patch) */
                const __resNC = await fetch(req ? req.url : input, __initNC)
                return __resNC
              } catch (eNC) {
                return new Response(JSON.stringify({ error: { message: String(eNC?.message || eNC) } }), { status: 502, headers: { "Content-Type": "application/json" } })
              }
            }
            if (inScope && Array.isArray(parsedBody.messages) && chatPath) {
              let changed = false
              for (const message of parsedBody.messages) {
                // A lone `reasoning` carries real thinking (pi sends it that
                // way); only drop the replayed alias when reasoning_content
                // is present too, as magpie#7668 measured.
                if (message && typeof message === "object" && message.role === "assistant" && Object.hasOwn(message, "reasoning") && Object.hasOwn(message, "reasoning_content")) {
                  delete message.reasoning
                  changed = true
                }
              }
              if (changed) {
                bodyText = JSON.stringify(parsedBody)
                parsedBody = JSON.parse(bodyText)
              }
            }
            if (chatPath && objectParams(parsedBody)) {
              bodyText = JSON.stringify(parsedBody)
              parsedBody = JSON.parse(bodyText)
            }

            let a
            let didRenew = false
            try {
              ;({ a, didRenew } = await currentAuth(client, await getAuth(), false, { getAuth }))
            } catch (e) {
              const expired = e?.signIn === "expired"
              return new Response(
                JSON.stringify({
                  error: {
                    message: e?.message ?? String(e),
                    type: expired ? "authentication_error" : "api_error",
                  },
                }),
                {
                  status: expired ? 401 : 502,
                  headers: {
                    "Content-Type": "application/json",
                    "X-Magpie-Sign-In": expired ? "expired" : "kept",
                  },
                },
              )
            }
            // The levels a model takes come from the catalog. Warm it here, and
            // again when the base URL changed, so a request that arrives before
            // any model listing still gets levelled.
            const accountKey = accountKeyOf(a)
            await warmCatalog(a.access, accountKey)
            const accountModels = catalogOf(accountKey)
            const thinking = thinkingOf(requestedModel, accountModels)
            if (thinking) {
              const levelled = applyThinkingLevel(bodyText, thinking)
              if (levelled) bodyText = levelled
            }
            // What the account's own catalog says of the model asked for. Its own
            // spelling goes out in place of the other one, and a model it lists
            // neither way is not sent at all: on a paid account Raccoon answers an
            // id it does not know with the account's default model (measured:
            // `sn-does-not-exist` came back as `raccoon-090dd3-p`), which bills a
            // request for one model as another.
            if (chatPath && requestedModel && accountModels) {
              let models = accountModels
              let sent = modelFor(requestedModel, models)
              if (sent === null) {
                // the list may be from before the account was given the model:
                // one past its time is read again first, and when that fails
                // nothing is known, so the request goes as it came
                models = await fetchLiveModels(a.access, accountKey).catch(() => null)
                sent = models ? modelFor(requestedModel, models) : requestedModel
              }
              if (sent === null) return unservedAnswer(requestedModel, didRenew ? "renewed" : "kept")
              // changed on what goes out, its thinking level included:
              // parsedBody is what the host sent
              const out = JSON.parse(bodyText)
              let changed = sent !== requestedModel
              if (changed) out.model = sent
              const vendorId = sent.slice(sent.lastIndexOf("/") + 1)
              if (capOutput(out, models?.find((m) => m.id === vendorId))) changed = true
              if (changed) bodyText = JSON.stringify(out)
            }

            const sendOnce = (cred) => {
              // the conversation is read from what the host sent; what goes
              // to Raccoon is the desktop client's own headers, never the
              // host's or the agent's (an agent's User-Agent, a stray x-api-key)
              const session = sessionFor(new Headers(init?.headers ?? req?.headers), parsedBody, cred?.uid || cred?.accountId || "")
              const headers = new Headers(clientChatHeaders())
              headers.set("Authorization", "Bearer " + cred.access)
              try { const __ckL345 = __rSrCallerInfoV2(headers, parsedBody); if (__ckL345.isSummary) headers.set("X-RACCOON-Call-Kind", "context_summary"); else if (__ckL345.isMemory) headers.set("X-RACCOON-Call-Kind", "memory_extract") } catch {} /* raccoon antirisk v3.4.5 round2 seal (local patch) */
              if (session) {
                headers.set("X-RACCOON-Session-ID", session)
                const turn = turnOf(session, parsedBody)
                if (turn) headers.set("X-RACCOON-Turn-ID", turn)
              }
              return fetch(req ? req.url : input, {
                ...init,
                method: init?.method ?? req?.method ?? "POST",
                headers,
                body: bodyText,
              })
            }

            let res = await sendOnce(a)
            let __refreshRefusedV344 = false
            if (res.status === 401 && a.refresh && a.source !== "desktop") {
              try {
                const retryAuth = await currentAuth(client, a, true, { getAuth })
                a = retryAuth.a
                didRenew = true
                res = await sendOnce(a)
              } catch (__eR344) { if (__eR344 && __eR344.signIn === "expired") __refreshRefusedV344 = true }
            }
            const signInState = res.status === 401 ? (__refreshRefusedV344 ? "expired" : "kept") : (didRenew && res.ok ? "renewed" : "kept") /* raccoon antirisk v3.4.4 final seal (local patch) */
            const restricted = await restrictedAnswer(res, signInState, a?.access)
            if (restricted) return restricted
            const short = await creditsAnswer(res, signInState, a?.access)
            if (short) return short
            return rewriteSseModel(res, requestedModel, signInState)
          },
        }
      },
      async usage(getAuth) { // raccoon antirisk v3.2 protocol parity + control-plane seal (local patch) usage cache & refusal guard
        const __origUsageV32 = async () => {
        try { __adaptiveSyncTickedModels() } catch {}
        const auth = await getAuth()
        if (auth?.type !== "oauth" || !(auth.access || auth.source === "desktop")) {
          return { error: "not signed in", signIn: "kept" }
        }
        try {
          let { a, didRenew } = await currentAuth(client, auth, false, { getAuth })
          let result
          try {
            result = await queryUsage(a.access, usageAccount(a))
          } catch (e) {
            if (e?.status === 401 && a.refresh && a.source !== "desktop") {
              const retryAuth = await currentAuth(client, a, true, { getAuth })
              a = retryAuth.a
              didRenew = true
              result = await queryUsage(a.access, usageAccount(a))
            } else {
              throw e
            }
          }
          return {
            ...result,
            // The card's name: the phone when the record has one, else what
            // the account is called (an older record has no phone).
            user: a.cardName || a.accountId || a.name || a.uid,
            // while the day's credits wait, a button that opens Raccoon's
            // own claim page (plugins #2290); a magpie that shows card
            // buttons says so, an older one and OpenCode ignore the field
            ...((() => { const _acts = []; if (magpie?.cardActions) { _acts.push(__OPEN_BROWSER_ACTION_V1, __CHECKIN_CARD_ACTION_V1, CLAIM_ACTION) /* raccoon antirisk v3.4.3 pool & session isolation seal (local patch) */ } return _acts.length ? { actions: _acts } : {} })()),
            // the balance was just read with the token requests use (a 401 or
            // 200001/200003 throws), so this sign-in works now: "renewed"
            // takes off a lapse magpie marked before (a request's 401, a
            // refresh that failed), as agy-cli (plugins#2309) and agy-tui
            // (0.1.96) do. "kept" unless it had just refreshed left the
            // account signed out in magpie while its credits read fine. A
            // failed read below still says "kept", or "expired".
            signIn: "renewed",
          }
        } catch (e) {
          return {
            error: e?.message ?? String(e),
            signIn: e?.signIn === "expired" ? "expired" : "kept",
          }
        }
      
        }
        try {
          const __gaU = await getAuth().catch(() => null)
          const __subU = __gaU?.access ? String((decodeJwtClaims(__gaU.access) || {}).sub || __gaU.accountId || "u") : "u"
          const __stU = __rSrCtrlCoolStateV32()
          const __ckU = __stU.usageCache.get(__subU)
          const __withActsV343 = (val) => { if (val && typeof val === "object" && !val.error && magpie?.cardActions) return { ...val, actions: [__OPEN_BROWSER_ACTION_V1, __CHECKIN_CARD_ACTION_V1, CLAIM_ACTION] }; return val } // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
          if (Number(__stU.usageBadUntil[__subU] || 0) > Date.now()) {
            if (__ckU && Date.now() - __ckU.at < 30 * 60e3) return __withActsV343(__ckU.val)
            return { error: "usage query paused 30m after upstream rate/refusal (account protection)" }
          }
          if (__ckU && Date.now() - __ckU.at < 5 * 60e3) return __withActsV343(__ckU.val)
          const __valU = await __origUsageV32()
          if (__valU && !__valU.error) __stU.usageCache.set(__subU, { at: Date.now(), val: __valU })
          else if (__valU && __valU.error) __stU.usageBadUntil[__subU] = Date.now() + 5 * 60e3
          return __valU
        } catch { return await __origUsageV32() }
      },
      // the card's button (CLAIM_ACTION), on the user's click alone: it
      // opens Raccoon's web app in the user's browser, where Raccoon's own
      // page runs its captcha and claims; nothing is sent from here
      async action(getAuth, provider, { id } = {}) {
    if (id === __OPEN_BROWSER_ACTION_V1.id) {
      const auth = await getAuth()
      return await __camOpenAccountBrowserV1(auth || {})
    }
    if (id === __CHECKIN_CARD_ACTION_V1.id) { // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
      const auth = await getAuth()
      if (auth?.type !== "oauth" || !(auth.access || auth.source === "desktop")) return { message: "该账号未登录", messages: { zh: "该账号未登录" } }
      let __lastAuthV1 = auth
      let __chkResV1 = null
      let __expiredHardV343 = false
      try {
        let { a } = await currentAuth(client, auth, false, { getAuth })
        __lastAuthV1 = a || auth
        try { __chkResV1 = await performCheckIn(__lastAuthV1, saveAuth) } catch (e) {
          if (e?.status === 401 && __lastAuthV1.refresh && __lastAuthV1.source !== "desktop") {
            try {
              ;({ a } = await currentAuth(client, __lastAuthV1, true, { getAuth }))
              __lastAuthV1 = a || __lastAuthV1
              __chkResV1 = await performCheckIn(__lastAuthV1, saveAuth)
            } catch (e2) {
              if (e2?.signIn === "expired" || e2?.status === 401) __expiredHardV343 = true
            }
          } else if (e?.status === 401 && __lastAuthV1.source === "desktop") {
            __expiredHardV343 = true
          }
        }
      } catch (e0) {
        if (e0?.signIn === "expired") __expiredHardV343 = true
      }
      if (__expiredHardV343) {
        const mExp = "该账号登录态已失效（刷新被拒绝），请先在 Magpie 重新登录该账号后再签到（未弹出无效窗口）"
        return { message: mExp, messages: { zh: mExp } }
      }
      if (__chkResV1 && (__chkResV1.outcome === "done" || __chkResV1.outcome === "claimed")) {
        const zhOk = __chkResV1.outcome === "done" ? (__chkResV1.message || "今日已签到") : (__chkResV1.message || "签到成功")
        return { message: zhOk, messages: { zh: zhOk } }
      }
      const __opR = await __rSrOpenCheckinChromeNativeV1(__lastAuthV1)
      return __opR
    }
    if (id !== CLAIM_ACTION.id) throw new Error("Raccoon's card has no action " + JSON.stringify(String(id)))
    {
      // Card "领取每日积分" / "领取积分" button: ALWAYS open pure native Chrome with login state (never default Edge)
      try {
        const __au = await getAuth()
        if (__au?.access) {
          try {
            const { a: __freshA } = await currentAuth(client, __au, false, { getAuth })
            if (__freshA?.access) return await __rSrOpenCheckinChromeNativeV1(__freshA)
          } catch {}
          return await __rSrOpenCheckinChromeNativeV1(__au)
        }
        return { message: "该账号未登录", messages: { zh: "该账号未登录" } }
      } catch (e) {
        const m = e?.message ?? String(e)
        return { message: m, messages: { zh: m } }
      }
    }
      },
async checkin(getAuth) { // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch) /* v3.4.6 */ /* raccoon manual checkin always-popup live-cookie fix v3.4.6 (local patch) */
        const __popOffP = {}; void __popOffP;
        const auth = await getAuth()
        if (auth?.type !== "oauth" || !(auth.access || auth.source === "desktop")) {
          return { outcome: "failed", message: "not signed in" }
        }
        // Detect background automatic loop vs a human pressing "Check in now":
        // Magpie sets pluginCheckins.raccoon=false when owner wants manual popup-only mode.
        // Even when switch is true, an explicit press must be allowed to open Chrome if not done.
        let __autoOn = false
        try {
          const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
          const st = JSON.parse(__crFs.readFileSync(cfgDir + "/settings.json", "utf8"))
          __autoOn = st?.pluginCheckins?.raccoon === true
        } catch { __autoOn = false }
        let __aCk = auth
        let __rCk = null
        let __expiredHard = false
        try {
          let { a } = await currentAuth(client, auth, false, { getAuth })
          __aCk = a || auth
          try {
            __rCk = await performCheckIn(__aCk, saveAuth)
          } catch (e) {
            if (e?.status === 401 || e?.signIn === "expired") { if (!(__aCk.refresh && __aCk.source !== "desktop")) __expiredHard = true } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
            if (e?.status === 401 && __aCk.refresh && __aCk.source !== "desktop") {
              try {
                ;({ a } = await currentAuth(client, __aCk, true, { getAuth }))
                __aCk = a || __aCk
                __rCk = await performCheckIn(__aCk, saveAuth)
              } catch (e2) {
                if (e2?.signIn === "expired" || e2?.status === 401) __expiredHard = true
                __rCk = { outcome: "failed", message: e2?.message ?? String(e2) }
              }
            } else {
              __rCk = { outcome: "failed", message: e?.message ?? String(e) }
            }
          }
        } catch (e) {
          if (e?.signIn === "expired") __expiredHard = true
          __rCk = { outcome: "failed", message: e?.message ?? String(e) }
        }
        // Auto switch ON and outcome needs NO human action -> pure silent return, never pop window.
        if (__autoOn && (__rCk?.outcome === "done" || __rCk?.outcome === "claimed" || __rCk?.outcome === "inactive" || __rCk?.outcome === "failed")) {
          return __rCk
        }
        // Already done today -> report done (do not spam windows for an already-claimed day).
        if (__rCk && (__rCk.outcome === "done" || __rCk.outcome === "claimed")) return __rCk /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        if (__expiredHard || __rCk?.signIn === "expired" || __rCk?._http401) return { outcome: "failed", message: "该账号登录态已失效且自动续期被拒，请先在 Magpie 重新登录此账号后再点签到。" }
        // Otherwise (captcha/action_required/inactive/failed or non-expired): ALWAYS open/focus native Chrome with fresh login state.
        // Do NOT attach .until from a non-done state (host otherwise suppresses future background/press checks).
        try {
          const __opRes = await __rSrOpenCheckinChromeNativeV1(__aCk)
          if (__opRes?.opened) {
            const __ckMsg = "已弹出带该账号登录态的 Chrome 领取页（" + String(__aCk?.phone || String(__aCk?.uid || "").slice(-4)) + "）：请在页面点「每日积分领取」并完成滑块（商汤验证码需本人拖动）。"
            // Return action_required (no until) so host lets user's next press trigger checkin again immediately.
            return { outcome: "action_required", credit: __rCk?.credit || 0, message: __ckMsg }
          }
          const __mFail = String(__opRes?.message || "未能打开 Chrome 领取窗口")
          // When auto is OFF (owner manual mode) and open failed, still report action_required? No: failed is honest; user can click again immediately because host allows failed.
          return { outcome: "failed", credit: __rCk?.credit || 0, message: (__mFail + "（" + String(__rCk?.message || "") + "）").slice(0, 280) }
        } catch (ePop) {
          return { outcome: "failed", credit: __rCk?.credit || 0, message: ("弹窗失败：" + String(ePop?.message || ePop)).slice(0, 280) }
        }
      },
      methods: [
        {
          type: "oauth",
          label: "商汤小浣熊账号 (Chrome 登录 / 自动返回)",
          authorize: async (opts, ctx) => browserSignIn(10 * 60 * 1000, Object.assign({}, (opts && typeof opts === "object" && !Array.isArray(opts)) ? opts : {}, { __signal: ctx?.signal })), // raccoon no-cdp pure native login v9 (local patch) signal
        },
        {
          type: "oauth",
          label: "商汤小浣熊桌面端登录态（读取本机客户端）",
          authorize: async () => desktopSignIn(),
        },
        {
          type: "oauth",
          label: "手动粘贴回调链接或 Token（非短信验证码）",
          authorize: async () => manualSignIn(),
        },
        {
          type: "oauth",
          label: "Chrome 指定手机号/代理登录（复用该号固定环境）",
          prompts: [
            { type: "text", key: "phone", message: "手机号（选填；填了则复用该手机号上次的 Chrome 固定环境与代理，留空则新建独立环境）", placeholder: "如 138...（可留空）" },
            { type: "text", key: "proxyPort", message: "出口代理端口（选填，如 18301 或 18326 台湾住宅线；填 direct 表示直连；留空跟随该账号绑定/默认线路）", placeholder: "18301 / 18326 / direct（可留空）" },
          ],
          authorize: async (inputs, ctx) => {
            const phone = String(inputs?.phone ?? "").trim()
            const pp = String(inputs?.proxyPort ?? "").trim()
            let proxyUrl = ""
            if (pp) proxyUrl = pp.toLowerCase() === "direct" ? "direct" : (pp.startsWith("http") ? pp : "http://127.0.0.1:" + pp.replace(/\D/g, ""))
            return browserSignIn(10 * 60 * 1000, { phone, ...(proxyUrl ? { proxyUrl } : {}), ...(ctx?.signal ? { __signal: ctx.signal } : {}) })
          },
        },
        {
          type: "oauth",
          label: "商汤小浣熊手机号 + 密码（仅本次登录，不保存密码）",
          prompts: [
            { type: "text", key: "phone", message: "手机号（可带国家码，如 +86 138...）", placeholder: "+86 13800138000" },
            { type: "password", key: "password", message: "密码" },
          ],
          authorize: async (inputs, ctx) => {
            const phone = String(inputs?.phone ?? "").trim()
            const password = String(inputs?.password ?? "")
            return {
              url: "",
              instructions: "正在用手机号和密码登录商汤小浣熊…",
              method: "auto",
              opened: true,
              callback: async () => {
                try {
                  return await passwordSignIn(phone, password)
                } catch (e) {
                  return { type: "failed", error: e?.message ?? String(e) }
                }
              },
            }
          },
        },
      ],
    },
  }
}


// raccoon mobile_login human-paced newcomer task v1 (local patch)
const __mtLog = (ev) => {
  try {
    const dir = (typeof __rSrHome === "function" ? __rSrHome() : "") + "/.config/magpie"
    const logP = process.env.RACCOON_MOBILE_TASK_LOG || (dir + "/raccoon-mobile-task.log")
    const line = JSON.stringify({ t: new Date().toISOString(), ...ev }) + "\n"
    __fs347.appendFileSync(logP, line)
  } catch {}
}
function __mtStateFile() {
  const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  return process.env.RACCOON_MOBILE_TASK_STATE || (cfg + "/raccoon-mobile-task-state.json")
}
function __mtReadState() {
  try { const j = JSON.parse(__fs347.readFileSync(__mtStateFile(), "utf8")); return j && typeof j === "object" ? j : {} } catch { return {} }
}
function __mtWriteState(st) {
  try {
    const fp = __mtStateFile()
    __fs347.mkdirSync(fp.replace(/[\\/][^\\/]+$/, ""), { recursive: true })
    const tmp = fp + "." + process.pid + ".tmp"
    __fs347.writeFileSync(tmp, JSON.stringify(st, null, 2), "utf8")
    __fs347.renameSync(tmp, fp)
  } catch {}
}
function __mtBearer(tok) { return "Bearer " + String(tok || "").replace(/^Bearer\s+/i, "") }
function __mtJwtExpMs(tok) {
  try {
    const p = String(tok || "").split(".")[1]
    const j = JSON.parse(Buffer.from(p, "base64").toString("utf8"))
    return Number(j?.exp || 0) * 1000
  } catch { return 0 }
}
function __mtMobileHeaders(tok) {
  return {
    "Authorization": __mtBearer(tok),
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Origin": "https://www.xiaohuanxiong.com",
    "Referer": "https://www.xiaohuanxiong.com/",
    "x-raccoon-language": "zh",
    "X-Client-Platform": "app-android",
    "X-Client-Version": "v1.1.4",
    "User-Agent": "Mozilla/5.0 (Linux; Android 13; 2304FPN6DC) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36",
  }
}
async function __mtFetch(url, init, proxyUrl) {
  // Android UA must not be overwritten by raccoonControlUaFetch (it only touches xiaohuanxiong non-chat and sets official control UA),
  // so we temporarily pass through bypass by using __v347Fetch* with Symbol bypass — which skips BOTH plugin wrappers and goes straight to bottom fetch.
  if (proxyUrl && proxyUrl !== "__DIRECT__") return await __v347FetchProxied(url, proxyUrl, init)
  return await __v347FetchDirect(url, init)
}
async function __mtRunOneAccount(acct, force = false) {
  const tok = acct.access
  const uid = String(acct.uid || "")
  if (!tok || !uid) return { status: "skip", reason: "no token/uid" }
  const st = __mtReadState()
  const now = Date.now()
  const rec = st[uid] || {}
  if (rec.done) return { status: "already_done" }
  if (!force && rec.nextAt && rec.nextAt > now) return { status: "waiting", until: rec.nextAt }
  const baseOrigin = "https://www.xiaohuanxiong.com"
  const resolvePx = (u) => {
    try {
      if (typeof __raccoonAllDirectV5 === "function" && __raccoonAllDirectV5()) return ""
      if (typeof __rSrProxyForUrlAndHeaders === "function") {
        const found = __rSrProxyForUrlAndHeaders(u, new Headers(__mtMobileHeaders(tok)), undefined)
        if (found && typeof found === "string") return found
      }
      return acct.proxy || ""
    } catch { return acct.proxy || "" }
  }
  const getTask = async () => {
    const r = await __mtFetch(`${baseOrigin}/api/web/points/v1/tasks`, { method: "GET", headers: __mtMobileHeaders(tok), signal: AbortSignal.timeout(15000) }, resolvePx(`${baseOrigin}/api/web/points/v1/tasks`))
    const j = await r.json().catch(() => ({}))
    if (!r.ok) { const e = new Error("tasks http " + r.status); e.httpStatus = r.status; e.body = JSON.stringify(j).slice(0, 120); throw e }
    return j?.data || {}
  }
  try {
    const data = await getTask()
    const list = Array.isArray(data.new_user_task_states) ? data.new_user_task_states : []
    const mt = list.find(x => x && x.key === "mobile_login")
    if (mt && (mt.status === "completed" || mt.status === "claimed")) {
      st[uid] = { ...rec, done: true, via: "already_completed", doneAt: now }
      __mtWriteState(st)
      __mtLog({ ev: "mobile_done_already", uid: uid.slice(0, 14) })
      return { status: "done", points: 0, message: "移动端新手任务此前已完成" }
    }
    if (mt && mt.status !== "incomplete" && mt.status !== "pending" && mt.status !== "claimable" && mt.status !== undefined) {
      st[uid] = { ...rec, nextAt: now + 6 * 3600e3, lastStatus: String(mt.status) }
      __mtWriteState(st)
      return { status: "skip_status", mtStatus: mt.status }
    }
    // Grant mobile onboarding via Android endpoint
    const gr = await __mtFetch(`${baseOrigin}/api/web/mobile/v1/login/points/grant`, {
      method: "POST", headers: __mtMobileHeaders(tok), body: "{}", signal: AbortSignal.timeout(15000),
    }, resolvePx(`${baseOrigin}/api/web/mobile/v1/login/points/grant`))
    const gj = await gr.json().catch(() => ({}))
    if (gr.status === 401 || gr.status === 403) {
      // do not hammer dead/expired credentials
      st[uid] = { ...rec, nextAt: now + (gr.status === 401 ? 12 * 3600e3 : 8 * 3600e3), failCount: (rec.failCount || 0) + 1, lastErr: "grant http " + gr.status }
      __mtWriteState(st)
      __mtLog({ ev: "mobile_grant_auth_refused", uid: uid.slice(0, 14), http: gr.status })
      return { status: "auth_refused", http: gr.status }
    }
    if (!gr.ok) {
      const fails = (rec.failCount || 0) + 1
      st[uid] = { ...rec, nextAt: now + (Math.min(fails, 5) * 1.5) * 3600e3, failCount: fails, lastErr: "grant http " + gr.status }
      __mtWriteState(st)
      __mtLog({ ev: "mobile_grant_http_err", uid: uid.slice(0, 14), http: gr.status })
      return { status: "http_error", http: gr.status }
    }
    // Verify task state flipped (or granted=true popup) — never lie "done"
    await new Promise(r => setTimeout(r, 1200))
    const after = await getTask()
    const m2 = (after.new_user_task_states || []).find(x => x && x.key === "mobile_login")
    const grantedNow = gj?.data?.granted === true || gj?.granted === true
    if ((m2 && (m2.status === "completed" || m2.status === "claimed")) || grantedNow) {
      const pts = Math.floor(Number(gj?.data?.popup?.points ?? gj?.popup?.points ?? 0)) || 0
      st[uid] = { ...rec, done: true, via: "granted", doneAt: now, points: pts }
      __mtWriteState(st)
      __mtLog({ ev: "mobile_granted_verified", uid: uid.slice(0, 14), points: pts })
      return { status: "done", points: pts, message: `移动端首次登录奖励已完成${pts ? " +" + pts : ""}` }
    }
    st[uid] = { ...rec, nextAt: now + 4 * 3600e3, failCount: (rec.failCount || 0) + 1, lastErr: "post-grant not confirmed" }
    __mtWriteState(st)
    __mtLog({ ev: "mobile_grant_unconfirmed", uid: uid.slice(0, 14) })
    return { status: "unconfirmed" }
  } catch (e) {
    const fails = (rec.failCount || 0) + 1
    const msg = String(e?.message || e)
    st[uid] = { ...rec, nextAt: now + Math.min(fails, 5) * 2 * 3600e3, failCount: fails, lastErr: msg.slice(0, 100) }
    __mtWriteState(st)
    __mtLog({ ev: "mobile_task_err", uid: uid.slice(0, 14), err: msg.slice(0, 100) })
    return { status: "error", message: msg.slice(0, 120) }
  }
}
function __mtTickGuard() { return true }
async function __mtMobileTaskTick() {
  // Beijing hour check: only 09:00–22:59 local human activity window
  const bjHour = process.env.RACCOON_MOBILE_TASK_TEST_HOUR !== undefined ? Number(process.env.RACCOON_MOBILE_TASK_TEST_HOUR) : (new Date(Date.now() + 8 * 3600e3)).getUTCHours()
  if (bjHour < 9 || bjHour >= 23) return { ran: 0, skipped: "off_hours" }
  const fp = (process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")) + "/plugin-auth.json"
  let raw = {}
  try { raw = JSON.parse(__fs347.readFileSync(fp, "utf8")) || {} } catch { return { ran: 0 } }
  const seenUid = new Set(), cands = []
  const walk = (o) => {
    if (!o || typeof o !== "object") return
    if (Array.isArray(o)) { o.forEach(walk); return }
    const uid = String(o.uid || "")
    if (uid && o.access && typeof o.access === "string" && o.access.startsWith("eyJ") && !seenUid.has(uid) && o.source !== "desktop") {
      seenUid.add(uid)
      cands.push({ uid, access: o.access, proxy: o.proxy || "" })
    }
    for (const v of Object.values(o)) walk(v)
  }
  walk(raw)
  const st = __mtReadState()
  const now = Date.now()
  const due = cands.filter(a => {
    const rec = st[a.uid] || {}
    if (rec.done) return false
    if (rec.nextAt && rec.nextAt > now) return false
    const expMs = __mtJwtExpMs(a.access)
    if (expMs && expMs < now + 10 * 60e3) return false // expired / near-expired access -> let normal chat or refresh update it first
    if (!rec.plannedAt) {
      // Human pacing: first discovery schedules claim 35–110 min later (not instantly upon login)
      const delayMin = 35 + Math.floor(Math.random() * 75)
      st[a.uid] = { ...rec, plannedAt: now, nextAt: now + delayMin * 60e3 }
      __mtWriteState(st)
      return false
    }
    return true
  })
  if (!due.length) return { ran: 0, pendingPlanned: Object.keys(st).length }
  // Pick ONE random due account per tick; cross-account gap enforced 20–60 min via global nextAllowedAt
  const gapKey = "__global__"
  const gNext = Number(st[gapKey]?.nextAt || 0)
  if (gNext > now) return { ran: 0, skipped: "global_gap" }
  due.sort(() => Math.random() - 0.5)
  const pick = due[0]
  const res = await __mtRunOneAccount(pick, true)
  const stAfter = __mtReadState()
  stAfter[gapKey] = { nextAt: Date.now() + (20 + Math.floor(Math.random() * 40)) * 60e3 }
  __mtWriteState(stAfter)
  return { ran: 1, uid: pick.uid.slice(0, 14), result: res }
}
try {
  if (!globalThis["__raccoonMobileTaskRunnerV1"] && process.env.RACCOON_DISABLE_MOBILE_TASKS !== "1") {
    globalThis["__raccoonMobileTaskRunnerV1"] = true
    const __tmr = setInterval(() => { __mtMobileTaskTick().catch(() => {}) }, 5 * 60e3)
    __tmr.unref?.()
    const __bootTmr = setTimeout(() => { __mtMobileTaskTick().catch(() => {}) }, (45 + Math.floor(Math.random() * 75)) * 1000)
    __bootTmr.unref?.()
  }
} catch {}

export const _internal = {
  settleMs: SETTLE_MS,
  unsaved,
  topBalance,
  browserSignIn,
  desktopAuthPath,
  desktopAuthCandidates,
  sameAccount,
  stripBearer,
  decodeJwtClaims,
  passwordSignIn,
  encryptCredential,
  splitPhone,
  jwtExpiryMs,
  hexIdToDecimal,
  extractUserId,
  extractDisplayName,
  parseCatalog,
  accountKeyOf,
  modelFor,
  listedModels,
  kinds,
  kindsWait,
  capOutput,
  catalogs,
  catalogPending,
  catalogWarm,
  normalizeRaccoonThinking,
  levelForEffort,
  applyThinkingLevel,
  objectParams,
  variantsFor,
  thinkingOf,
  parseCallbackInput,
  rewriteSseModel,
  beijingTodayKey,
  billKey,
  dailyClaimOf,
  claimWaiting,
  CLAIM_ACTION,
  CLAIM_PAGE,
  renewToken,
  performCheckIn,
  withJsonFileLock: __rV2WithJsonFileLock,
  desktopPlatform,
  clientChatHeaders,
  clientPlatform,
  desktopOnboardingSettled,
  maskSaid,
  replySaid,
  renewed,
  renewing,
}


// raccoon anti-risk smart router v37 (local patch):
// Account-level anti-risk scheduler with routing modes similar to Magpie's group router:
// - routing: least-usage-first + sticky session (会话保持: 整个会话, sticky affinity)
// - rate-limit behavior: rate-limited/banned accounts moved to last / parked (被限流时排到最后; 200114 parked 6h, 200109 parked 3h)
// - concurrency & pacing guard: per-account max in-flight cap, minimum start gap, gentle queue instead of retry storms.
// Uses healthy desktop auth.json token + any healthy stored pool tokens, never rotating onto parked accounts.
function __rSrBaseCfg() {
  const home = process.env.USERPROFILE || process.env.HOME || ""
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (home + "/.config/magpie")
  let f = {}
  try {
    const st = __rSrSt
    if (st.cfgCache && Date.now() - st.cfgAt < 5000) f = st.cfgCache
    else { f = JSON.parse(readFileSync(cfgDir + "/raccoon-router-config.json", "utf8")); st.cfgCache = f; st.cfgAt = Date.now() }
  } catch {}
  const num = (k, def) => { if (process.env["RACCOON_" + k]) return Number(process.env["RACCOON_" + k]); if (f[k] !== undefined && f[k] !== null && f[k] !== "") return Number(f[k]); return def }
  return {
    maxPerAccount: num("MAX_PER_ACCOUNT", 2),
    minGapMs: num("MIN_GAP_MS", 2500),
    queueTimeoutMs: num("QUEUE_TIMEOUT_MS", 90000),
    maxFailover: num("MAX_FAILOVER", 2),
    maxHourlyPerAccount: num("MAX_HOURLY_PER_ACCOUNT", 0),
  }
}
const __rSrCfg = new Proxy({}, { get(_t, prop) { return __rSrBaseCfg()[prop] } })
const __raccoonRouterStateVersion = "1.0.4-longout";
const __rSrSt = (() => {
  let st = globalThis.__raccoonSmartRouterV37;
  if (!st) st = globalThis.__raccoonSmartRouterV37 = { sticky: new Map(), inFlight: {}, lastStart: {}, recent: {}, nextAllowedAt: {}, cacheProxies: null, cacheProxiesAt: 0, cachePool: null, cachePoolAt: 0, healthCache: null, healthAt: 0, lastSaveAt: 0 };
  if (st.__stateVersion !== __raccoonRouterStateVersion) {
    st.inFlight = {};
    st.bulkHist = {};
    st.bulkLastAt = {};
    st.lastStart = {};
    st.sticky = st.sticky instanceof Map ? st.sticky : new Map();
    st.recent = st.recent || {};
    st.nextAllowedAt = st.nextAllowedAt || {};
    st.noCreditsUntilV34 = st.noCreditsUntilV34 || {};
    st.tokenOverrideV41 = st.tokenOverrideV41 || {};
    st.v3BulkCoolUntil = 0;
    st.v3BulkRejects = 0;
    st.__stateVersion = __raccoonRouterStateVersion;
  }
  return st;
})();

function __rSrHome() { return process.env.USERPROFILE || process.env.HOME || "" }
function __rSrHealthFile() { return (__rSrHome() ? (__rSrHome() + "/.config/magpie") : (__rSrHome() + "/.config/magpie")) + "/raccoon-smart-router-health.json" }

function __rSrReadHealth() {
  if (__rSrSt.healthCache && Date.now() - __rSrSt.healthAt < 1000) return __rSrSt.healthCache
  try {
    const j = JSON.parse(readFileSync(__rSrHealthFile(), "utf8"))
    if (j && typeof j === "object") { __rSrSt.healthCache = j; __rSrSt.healthAt = Date.now(); return j }
  } catch {}
  const empty = { accounts: {} }
  __rSrSt.healthCache = empty; __rSrSt.healthAt = Date.now()
  return empty
}
function __rSrSaveHealthNow(h) {
  try {
    const fp = __rSrHealthFile()
    const tmp = fp + "." + process.pid + "." + Math.random().toString(36).slice(2, 10) + ".tmp"
    writeFileSync(tmp, JSON.stringify(h, null, 1))
    try { renameSync(tmp, fp) } catch { try { __fsNsV39.unlinkSync(tmp) } catch {} return }
    __rSrSt.lastSaveAt = Date.now()
    __rSrSt.healthCache = h
    __rSrSt.healthAt = Date.now()
  } catch {}
}

function __rSrNoteHealth(key, patch, flushNow = false) { // raccoon antirisk v3.4 official parity root seal (local patch)
  const cur = __rSrReadHealth()
  const __hc = Object.assign({}, cur, { accounts: Object.assign({}, cur.accounts || {}) })
  __hc.accounts[key] = Object.assign({}, __hc.accounts[key] || {}, patch, { updatedAt: Date.now() })
  __rSrSt.healthCache = __hc
  __rSrSt.healthAt = Date.now()
  if (flushNow || Date.now() - (__rSrSt.lastSaveAt || 0) > 2000) __rSrSaveHealthNow(__hc)
}

function __rSrProxies() {
  if (__rSrSt.cacheProxies && Date.now() - __rSrSt.cacheProxiesAt < 10000) return __rSrSt.cacheProxies
  const out = {}
  try {
    const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const j = JSON.parse(readFileSync(cfg + "/raccoon-proxies.json", "utf8"))
    Object.assign(out, j?.accounts || j || {})
  } catch {}
  __rSrSt.cacheProxies = out; __rSrSt.cacheProxiesAt = Date.now()
  return out
}

function __rSrPxExtractPortV40(u) { try { return new URL(String(u)).port || "" } catch { return "" } }
function __rSrPxLockV40(cfgDir) {
  const lockDir = cfgDir + "/raccoon-proxies.lock"
  const spin = new Int32Array(new SharedArrayBuffer(4))
  for (let i = 0; i < 8; i++) { /* raccoon ip leak guard & fast lock v2 (local patch) */
    try { mkdirSync(lockDir); return lockDir } catch {}
    try { if (Date.now() - statSync(lockDir).mtimeMs > 30000) { __fsNsV39.rmSync(lockDir, { recursive: true, force: true }); continue } } catch {}
    try { Atomics.wait(spin, 0, 0, 20) } catch {}
  }
  return ""
}
function __rSrPxUnlockV40(lockDir) { if (lockDir) { try { __fsNsV39.rmSync(lockDir, { recursive: true, force: true }) } catch {} } }
function __rSrPxWriteAtomicV40(pxFile, j, cfgDir) {
  const tmp = pxFile + ".tmp." + process.pid
  writeFileSync(tmp, JSON.stringify(j, null, 2), "utf8")
  try { renameSync(tmp, pxFile) } catch { writeFileSync(pxFile, JSON.stringify(j, null, 2), "utf8") }
  __rSrSt.cacheProxies = Object.assign({}, j.accounts || {}); __rSrSt.cacheProxiesAt = Date.now()
}
function __rSrPxCleanResV40(j) {
  const now = Date.now()
  const out = {}
  for (const [id, r] of Object.entries(j?.reservations || {})) {
    if (r && typeof r.port === "number" && now - Number(r.at || 0) < 60 * 60 * 1000) out[id] = r
  }
  return out
}
function __rSrPxAutoPoolV40(j) { return Array.isArray(j.autoPool) ? j.autoPool.filter(x => typeof x === "string" && x.startsWith("http")) : [] }
function __rSrPxUsedPortsV40(acc, autoPool, reservations) {
  const used = new Set()
  for (const [k, u] of Object.entries(acc)) {
    if (k === "default" || k.startsWith("_")) continue
    const p = __rSrPxExtractPortV40(u); if (p) used.add(p)
  }
  for (const r of Object.values(reservations || {})) used.add(String(r.port))
  return used
}
function __rSrPxFirstFreeV40(autoPool, acc, usedPorts) {
  for (const u of autoPool) { const p = __rSrPxExtractPortV40(u); if (p && !usedPorts.has(p)) return { url: u, port: Number(p) } }
  return null
}
function __rSrReserveLoginV40() {
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const pxFile = cfgDir + "/raccoon-proxies.json"
  const lockDir = __rSrPxLockV40(cfgDir)
  if (!lockDir) return null
  try {
    const j = JSON.parse(readFileSync(pxFile, "utf8"))
    const autoPool = __rSrPxAutoPoolV40(j)
    if (!autoPool.length) { __rSrPxUnlockV40(lockDir); return null }
    const livePool = __p15LivePoolUrls(autoPool)
    const poolForNew = livePool.length ? livePool : autoPool.filter(u => (globalThis.__p15SlotCache?.alive || {})[u] !== false)
    const acc = Object.assign({}, j.accounts || {})
    const res = __rSrPxCleanResV40(j)
    const used = __rSrPxUsedPortsV40(acc, autoPool, res)
    const free = __rSrPxFirstFreeV40(poolForNew, acc, used)
    const resId = "r" + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36)
    let chosenPort, chosenUrl, sharedSlot = false
    if (free) {
      chosenPort = Number(free.port)
      chosenUrl = free.url
    } else {
      const resExtra = {}
      for (const rr of Object.values(res)) { if (rr && rr.port) resExtra[String(rr.port)] = (resExtra[String(rr.port)] || 0) + 1 }
      const over = __p15OverflowPick(poolForNew, acc, resExtra)
      chosenPort = Number(over.port)
      chosenUrl = over.url
      sharedSlot = true
    }
    res[resId] = { port: chosenPort, at: Date.now() }
    j.reservations = res
    j.accounts = acc
    const nextDefault = __rSrPxFirstFreeV40(poolForNew, acc, used)
    if (nextDefault) acc.default = nextDefault.url
    else if (!autoPool.includes(acc.default) || poolForNew.every(u => u !== acc.default)) acc.default = poolForNew[0]
    __rSrPxWriteAtomicV40(pxFile, j, cfgDir)
    __rSrPxUnlockV40(lockDir)
    return { resId, port: chosenPort, proxyUrl: chosenUrl, sharedSlot }
  } catch { __rSrPxUnlockV40(lockDir); return null }
}
function __rSrReleaseLoginV40(info) {
  const resId = info?.reservation?.resId
  if (!resId) return
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const pxFile = cfgDir + "/raccoon-proxies.json"
  const lockDir = __rSrPxLockV40(cfgDir)
  if (!lockDir) return
  try {
    const j = JSON.parse(readFileSync(pxFile, "utf8"))
    j.reservations = __rSrPxCleanResV40(j)
    delete j.reservations[resId]
    __rSrPxWriteAtomicV40(pxFile, j, cfgDir)
  } catch {} finally { __rSrPxUnlockV40(lockDir) }
}
function __rSrCommitLoginV40(info, result) {
  const resId = info?.reservation?.resId
  const proxyUrl = info?.reservation?.proxyUrl
  if (!proxyUrl || !result || result.type !== "success") return
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const pxFile = cfgDir + "/raccoon-proxies.json"
  const lockDir = __rSrPxLockV40(cfgDir)
  if (!lockDir) return
  try {
    const j = JSON.parse(readFileSync(pxFile, "utf8"))
    const autoPool = __rSrPxAutoPoolV40(j)
    const livePool = __p15LivePoolUrls(autoPool)
    const poolForNew = livePool.length ? livePool : autoPool.filter(u => (globalThis.__p15SlotCache?.alive || {})[u] !== false)
    const acc = Object.assign({}, j.accounts || {})
    const label = result.phone ? String(result.phone) : String(result.uid || result.accountId || "").slice(0, 14)
    j.reservations = __rSrPxCleanResV40(j)
    if (resId) delete j.reservations[resId]
    const usedOthers = __rSrPxUsedPortsV40(acc, autoPool, j.reservations)
    let finalUrl = proxyUrl
    const p0 = __rSrPxExtractPortV40(proxyUrl)
    if (p0 && usedOthers.has(String(p0)) && autoPool.some(u => String(__rSrPxExtractPortV40(u)) === String(p0))) {
      const altFree = __rSrPxFirstFreeV40(poolForNew, acc, usedOthers)
      const resExtra = {}
      for (const rr of Object.values(j.reservations)) { if (rr && rr.port) resExtra[String(rr.port)] = (resExtra[String(rr.port)] || 0) + 1 }
      const alt = altFree || __p15OverflowPick(poolForNew, acc, resExtra)
      finalUrl = alt.url
    }
    if (label) acc[label] = finalUrl
    if (result.uid) acc["pool:" + String(result.uid).slice(0, 24)] = finalUrl
    j.accounts = acc
    const used = __rSrPxUsedPortsV40(acc, autoPool, j.reservations)
    const nextDefault = __rSrPxFirstFreeV40(poolForNew, acc, used)
    if (nextDefault) acc.default = nextDefault.url
    else if (!autoPool.includes(acc.default) || poolForNew.every(u => u !== acc.default)) acc.default = poolForNew[0]
    __rSrPxWriteAtomicV40(pxFile, j, cfgDir)
  } catch {} finally { __rSrPxUnlockV40(lockDir) }
}
function __rSrAutoAssignProxiesV39(poolEntries, cfgDir) { // raccoon sticky auto ip allocator v1 (local patch)
  const pxFile = cfgDir + "/raccoon-proxies.json"
  let j = {}
  try { j = JSON.parse(readFileSync(pxFile, "utf8")) } catch { return {} }
  const autoPool = __rSrPxAutoPoolV40(j)
  if (!autoPool.length) return Object.assign({}, (j.accounts && typeof j.accounts === "object") ? j.accounts : {})
  const baseAcc = Object.assign({}, (j.accounts && typeof j.accounts === "object") ? j.accounts : {})
  const items = []
  for (const e of (poolEntries || [])) {
    if (!e || e.kind === "desktop") continue
    const lbl = String(e.label || "").trim()
    if (!lbl || lbl === "桌面端" || lbl === "default") continue
    const pkey = (e.key && String(e.key).startsWith("pool:")) ? String(e.key) : ""
    const gid = pkey || ("lbl:" + lbl)
    if (!items.some(x => x.gid === gid)) items.push({ gid, lbl, pkey })
  }
  const lockDir = __rSrPxLockV40(cfgDir)
  if (!lockDir) return baseAcc
  let outAcc = baseAcc
  try {
    try { j = JSON.parse(readFileSync(pxFile, "utf8")) } catch {}
    let acc = Object.assign({}, (j.accounts && typeof j.accounts === "object") ? j.accounts : {})
    j.reservations = __rSrPxCleanResV40(j)
    let changed = false
    const __livePool0 = __p15LivePoolUrls(autoPool)
    const poolForNew = __livePool0.length ? __livePool0 : autoPool
    const ownerOfPort = {}
    for (const it of items) {
      let url = (it.pkey && acc[it.pkey]) || acc[it.lbl] || ""
      let port = url ? __rSrPxExtractPortV40(url) : null
      const isPoolPort = port && autoPool.some(u => String(__rSrPxExtractPortV40(u)) === String(port))
      let needNew = false
      if (!url || !port) needNew = true
      else if (isPoolPort && poolForNew.length && !poolForNew.some(u => String(__rSrPxExtractPortV40(u)) === String(port))) needNew = true // raccoon proxy pool selfheal & password proxy v1 (local patch)
      else if (isPoolPort && ownerOfPort[String(port)] && ownerOfPort[String(port)] !== it.gid) needNew = true // two accounts on same pool port -> split to free clean IP
      if (needNew) {
        const used = __rSrPxUsedPortsV40(acc, autoPool, j.reservations)
        for (const k of Object.keys(ownerOfPort)) used.add(k)
        const free = __rSrPxFirstFreeV40(poolForNew, acc, used)
        if (free) {
          url = free.url; port = String(free.port); changed = true
        } else if (!url || !acc[it.lbl]) {
          const resExtra = {}
          for (const rr of Object.values(j.reservations || {})) { if (rr && rr.port) resExtra[String(rr.port)] = (resExtra[String(rr.port)] || 0) + 1 }
          for (const k2 of Object.keys(ownerOfPort)) resExtra[k2] = (resExtra[k2] || 0) + 1
          const over = __p15OverflowPick(poolForNew, acc, resExtra)
          url = over.url
          port = String(over.port)
          if (url !== acc[it.lbl] || (it.pkey && url !== acc[it.pkey])) changed = true
        }
      }
      if (url) {
        if (acc[it.lbl] !== url) { acc[it.lbl] = url; changed = true }
        if (it.pkey && acc[it.pkey] !== url) { acc[it.pkey] = url; changed = true }
        if (port) { ownerOfPort[String(port)] = it.gid }
      }
    }
    const usedFinal = __rSrPxUsedPortsV40(acc, autoPool, j.reservations)
    const nextDef = __rSrPxFirstFreeV40(poolForNew, acc, usedFinal)
    if (nextDef && acc.default !== nextDef.url) { acc.default = nextDef.url; changed = true }
    if (changed) {
      j.accounts = acc
      __rSrPxWriteAtomicV40(pxFile, j, cfgDir)
    }
    __rSrSt.cacheProxies = Object.assign({}, acc); __rSrSt.cacheProxiesAt = Date.now()
    outAcc = acc
    // sync Camoufox per-account browser port/PAC to live binding (throttled 60s)
    try {
      if (Date.now() - Number(__rSrSt.camIpSyncAt || 0) > 60000) {
        __rSrSt.camIpSyncAt = Date.now()
        const camMapPath = "D:/小浣熊养号/camoufox-accounts.json"
        const m = JSON.parse(readFileSync(camMapPath, "utf8"))
        let mChanged = false
        const byUid = (m && m.byUid && typeof m.byUid === "object") ? m.byUid : {}
        for (const uid of Object.keys(byUid)) {
          const ent = byUid[uid]
          if (!ent) continue
          const u = acc["pool:" + String(uid).slice(0, 24)] || (ent.phone && acc[ent.phone]) || ""
          const p = u ? Number(__rSrPxExtractPortV40(u)) : 0
          if (!p) continue
          if (Number(ent.proxyPort) !== p) { ent.proxyPort = p; mChanged = true }
          if (ent.proxyUrl !== "http://127.0.0.1:" + p) { ent.proxyUrl = "http://127.0.0.1:" + p; mChanged = true }
          try {
            if (ent.profileDir && statSync(ent.profileDir).isDirectory()) __camV1WriteProfileNet(ent.profileDir, p)
          } catch {}
        }
        if (mChanged) writeFileSync(camMapPath, JSON.stringify(m, null, 2), "utf8")
      }
    } catch {}
  } catch {} finally { __rSrPxUnlockV40(lockDir) }
  return outAcc
}

function __rSrPool() {
  try { const __cfP = (process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")) + "/plugin-auth.json"; const __mtP = __fsNsV39.statSync(__cfP).mtimeMs; if (__rSrSt.poolAuthMtimeMsV34 !== __mtP) __rSrSt.cachePoolAt = 0; __rSrSt.poolAuthMtimeMsV34 = __mtP } catch {}
  if (__rSrSt.cachePool && Date.now() - __rSrSt.cachePoolAt < 20000) return __rSrSt.cachePool
  const out = [], seen = new Set() // raccoon audit hardening v39 (local patch)
  let __useDesktop = false; try { __useDesktop = JSON.parse(readFileSync((__rSrHome() + "/.config/magpie") + "/raccoon-router-config.json", "utf8"))?.useDesktopToken === true } catch {}
  // desktop current login token
  try {
    const p = __rSrHome() + "/.office-raccoon/agent/config/auth.json"
    const j = JSON.parse(readFileSync(p, "utf8"))
    const tok = j?.access_token || j?.access
    if (__useDesktop && tok && !seen.has(tok)) { seen.add(tok); out.push({ key: "desktop:" + tok.slice(-18), kind: "desktop", label: "桌面端", token: tok }) }
  } catch {}
  try {
    const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const raw = JSON.parse(readFileSync(cfg + "/plugin-auth.json", "utf8"))
    for (const [k, v] of Object.entries(raw || {})) {
      if (!v || typeof v !== "object" || !v.access) continue
      const isR = k === "raccoon" || k.startsWith("raccoon#") || String(v.accountId || "").startsWith("Raccoon-")
      if (!isR || seen.has(v.access)) continue
      try { const __dj = JSON.parse(readFileSync((process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")) + "/raccoon-disabled-accounts.json", "utf8")); const __u = String(v.uid || ""); if (__u && __dj && ((__dj[__u] && __dj[__u].disabled) || (Array.isArray(__dj) && __dj.includes(__u)) || (__dj.accounts && __dj.accounts[__u]))) continue } catch {}
      seen.add(v.access)
      out.push({ key: "pool:" + (v.uid || k).slice(0, 24), kind: "stored", label: v.phone || (v.uid || k).slice(0, 14), token: v.access, slotKey: k })
    }
  } catch {}
  const __cfgDirV39 = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const __px = __rSrAutoAssignProxiesV39(out, __cfgDirV39)
  __rSrSt.cacheProxies = __px; __rSrSt.cacheProxiesAt = Date.now()
  for (const e of out) {
    const lbl = String(e.label || "")
    e.proxy = __raccoonAllDirectV5() ? "" : (__px[e.key] || __px["pool:" + String(e.slotKey || "")] || __px[lbl] || __px[String(e.token || "").slice(-4)] || __px.default || (() => { try { return __raccoonDefaultProxyV1(__raccoonReadPxJsonV1()) } catch { return __px.default || "" } })()) // raccoon per-account proxy binding fidelity v1 (local patch) // raccoon all-direct + per-profile fingerprint v5 (local patch)
  }
  __rSrSt.cachePool = out
  __rSrSt.cachePoolAt = Date.now()
  return out
}

function __rSrSessionKey(headersObj, parsedBody) {
  const h = headersObj || {}
  const hdr = (n) => { try { return h.get ? h.get(n) : (h[n] || h[n.toLowerCase()] || "") } catch { return "" } }
  const s = hdr("X-RACCOON-Session-ID") || hdr("x-session-id") || hdr("x-conversation-id") || hdr("x-magpie-session")
  if (s && !/^magpie-[0-9a-f]{24}$/.test(String(s))) return String(s)
  const msgs = Array.isArray(parsedBody?.messages) ? parsedBody.messages : []
  const firstUser = msgs.find(m => m.role === "user")
  const sys = msgs.find(m => m.role === "system")
  const seed = (__rSrText(sys?.content).slice(0, 300) + "\u0000" + __rSrText(firstUser?.content).slice(0, 400)) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch) (v38: omit model & volatile system prompt so session stays stable)
  return "conv-" + Math.abs([...seed].reduce((a, c) => ((a << 5) - a + c.charCodeAt(0)) | 0, 0)).toString(36)
}
function __rSrText(c) {
  if (typeof c === "string") return c
  if (Array.isArray(c)) return c.map(p => (p && typeof p.text === "string") ? p.text : "").join(" ")
  return c == null ? "" : String(c)
}

function __rSrHealthy(e, h, now, cleanModel = "") {
  const a = h?.accounts?.[e.key] || {}
  if ((Number(a.bannedUntil) || 0) > now || (Number(a.coolUntil) || 0) > now) return false
  if (cleanModel && h?.modelCool) {
    const until = Number(Math.max(Number(h.modelCool[e.key + "::" + cleanModel]) || 0, Number(h.modelCool[e.key + "::" + (cleanModel.endsWith("-p") ? cleanModel.slice(0, -2) : cleanModel + "-p")]) || 0) /* raccoon antirisk v3.4.3 pool & session isolation seal (local patch) */) || 0
    if (until > now) return false
  }
  return true
}
function __rSrCfgV41() {
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  if (__rSrSt.cfg41Cache && Date.now() - (__rSrSt.cfg41At || 0) < 5000) return __rSrSt.cfg41Cache
  let j = {}
  try { j = JSON.parse(readFileSync(cfgDir + "/raccoon-router-config.json", "utf8")) } catch {}
  const num = (k, def) => { if (process.env["RACCOON_" + k] !== undefined && process.env["RACCOON_" + k] !== "") return Number(process.env["RACCOON_" + k]); if (j[k] !== undefined && j[k] !== null && j[k] !== "") return Number(j[k]); return def }
  const c = {
    tpm: num("TPM", 1500000), tpm5m: num("TPM_5M", 5000000), daily: num("DAILY_TOK", 40000000), pool1h: num("POOL_1H_TOK", 40000000),
    slowStartScale: num("SLOW_START_SCALE", 0.25), slowStartHours: num("SLOW_START_HOURS", 4),
    cascadeScale: num("CASCADE_SCALE", 0.5), cool109Hours: num("COOL_109_HOURS", 4), cool109RepeatHours: num("COOL_109_REPEAT_HOURS", 24),
    cool200114Hours: num("COOL_200114_HOURS", 6), modelCoolMin: num("MODEL_COOL_MIN", 25),
    ttfbTimeoutMs: num("TTFB_TIMEOUT_MS", 60000), totalBudgetMs: num("REQ_BUDGET_MS", 90000),
    maxPerAccount: num("MAX_PER_ACCOUNT", __rSrCfg.maxPerAccount || 2),
    newAccountWarmHours: num("NEW_ACCOUNT_WARM_HOURS", 24),
    bulkMinGapMs: num("BULK_MIN_GAP_MS", 20000),
    bulkMaxTok10m: num("BULK_MAX_TOK_10M", 300000),
    bulkFailFast109: j.BULK_FAILFAST_109 === undefined ? true : !!j.BULK_FAILFAST_109,
    interactive109MaxTries: num("INTERACTIVE_109_MAX_TRIES", 2), // raccoon antirisk 200109 root fix v2 (local patch)
  }
  __rSrSt.cfg41Cache = c; __rSrSt.cfg41At = Date.now()
  return c
}

function __rSrEstTokensV41(parsedBody) {
  let text = ""
  try { text = JSON.stringify(parsedBody?.messages || []) + (parsedBody?.tools ? JSON.stringify(parsedBody.tools) : "") } catch { text = String(parsedBody?.messages || "") }
  text = text.replace(/data:[^;\s"']{0,80}?;base64,[A-Za-z0-9+/=]{500,}/g, "data:image/jpeg;base64,<image>")
  const m = text.match(/[\u3000-\u9fff\uff00-\uffef]/g)
  const cjk = m ? m.length : 0
  const nonCjk = text.length - cjk
  const est = Math.ceil(cjk * 0.9 + nonCjk / 3.5)
  return Math.min(512000, Math.max(1, est))
}

function __rSrTokListV41(h, key) {
  h.v41Tok = h.v41Tok || {}
  const arr = Array.isArray(h.v41Tok[key]) ? h.v41Tok[key] : []
  const now = Date.now()
  const pruned = arr.filter(x => Array.isArray(x) && x[0] >= now - 25 * 3600e3)
  h.v41Tok[key] = pruned
  return pruned
}

function __rSrBudgetCheckV41(key, estTok, now, h) {
  estTok = Math.min(Number(estTok) || 0, 60000) // raccoon bulk budget fix: never let one huge context prompt exceed window budget
  // raccoon antirisk 200109 root fix v2 (local patch): real token budget & slowStart/cascade scaling active
  const c = __rSrCfgV41()
  const acc = (h.accounts && h.accounts[key]) || {}
  let scale = 1
  if ((Number(acc.slowStartUntil) || 0) > now) scale *= c.slowStartScale
  if ((Number(h.cascadeUntil) || 0) > now) scale *= c.cascadeScale
  const ev = __rSrTokListV41(h, key)
  const poolEv = __rSrTokListV41(h, "__pool__")
  const sumW = (list, ms) => list.reduce((s, x) => s + (now - x[0] <= ms ? x[1] : 0), 0)
  const oldestExpiry = (list, ms) => { const old = list.filter(x => now - x[0] <= ms).map(x => x[0]); if (!old.length) return 0; return Math.max(1000, Math.min(...old) + ms - now) }
  const s1 = sumW(ev, 60e3), s5 = sumW(ev, 300e3), sd = sumW(ev, 86400e3), sp1 = sumW(poolEv, 3600e3)
  const L1 = c.tpm * scale, L5 = c.tpm5m * scale, LD = c.daily * scale, LP = c.pool1h
  if (s1 > 0 && s1 + estTok > L1) return { ok: false, reason: "account_tpm", waitMs: oldestExpiry(ev, 60e3) || 5000 } // lone-request passthrough: a single big context request is not a burst
  if (s5 > 0 && s5 + estTok > L5) return { ok: false, reason: "account_tpm5m", waitMs: oldestExpiry(ev, 300e3) || 10000 } // lone-request passthrough
  if (sd + estTok > LD) return { ok: false, reason: "account_daily", waitMs: 30 * 60e3 }
  if (sp1 + estTok > LP) return { ok: false, reason: "pool_1h", waitMs: oldestExpiry(poolEv, 3600e3) || 30 * 60e3 }
  return { ok: true, reason: "", waitMs: 0 }
}

function __rSrRecordTokensV41(key, estTok, actualTok) {
  const now = Date.now()
  const h = __rSrReadHealth()
  const rawTok = (typeof actualTok === "number" && actualTok > 0) ? actualTok : estTok
  const tok = Math.min(200000, Math.max(1, Number(rawTok) || 1))
  __rSrTokListV41(h, key).push([now, tok])
  __rSrTokListV41(h, "__pool__").push([now, tok])
  if (now - (__rSrSt.lastSaveAt || 0) > 2000) __rSrSaveHealthNow(h)
}

function __rSrReconcileTokensV41(key, estTok, actualTok) {
  if (typeof actualTok !== "number" || actualTok <= 0) return
  const h = __rSrReadHealth()
  const a = __rSrTokListV41(h, key)
  const b = __rSrTokListV41(h, "__pool__")
  const prevTok = Math.min(200000, Math.max(1, Number(estTok) || 1))
  const newTok = Math.min(200000, Math.max(1, actualTok))
  if (a.length) a[a.length - 1] = [a[a.length - 1][0], newTok]
  if (b.length) b[b.length - 1] = [b[b.length - 1][0], newTok]
  __rSrSaveHealthNow(h)
}


// raccoon rate-limit park auto-resume & login proxy fix v1 (local patch)
function __rlParkPathR() {
  const home = process.env.USERPROFILE || process.env.HOME || ""
  const cfg = process.env.MAGPIE_CONFIG_DIR || (home + "/.config/magpie")
  return cfg + "/account-rate-limit-park.json"
}
import { renameSync as __rlRenameSyncV1 } from "node:fs"
function __rlParkReadR(force = false) {
  const now = Date.now()
  const c = globalThis.__rlParkCacheR || (globalThis.__rlParkCacheR = { at: 0, data: {} })
  if (!force && now - c.at < 1500) return c.data
  try {
    const j = JSON.parse(readFileSync(__rlParkPathR(), "utf8"))
    if (j && typeof j === "object" && !Array.isArray(j)) c.data = j // raccoon audit p0 pac & http probe & atomic park v1 (local patch): only replace on valid parse, else keep last-known-good
  } catch {}
  c.at = now
  return c.data
}
function __rlAtomicWriteV1(p, txt) {
  const tmp = p + "." + process.pid + "." + Math.random().toString(36).slice(2) + ".tmp"
  writeFileSync(tmp, txt, "utf8")
  __rlRenameSyncV1(tmp, p)
}
function __rlWriteStatusV1(fresh) {
  try {
    const st = {}
    for (const sec of ["raccoon", "trae-cn"]) {
      st[sec] = Object.entries(fresh[sec] || {}).map(([id, v]) => ({ id, restoreAt: new Date(Number(v.until)).toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }), reason: v.reason || "", code: v.code || "" }))
    }
    const sf = "D:/小浣熊养号/限流停用状态.json"
    __rlAtomicWriteV1(sf, JSON.stringify({ updatedAt: new Date().toLocaleString("zh-CN", { timeZone: "Asia/Shanghai", hour12: false }), note: "当前因限流被停用(暂停分配请求)的账号及自动恢复时间；到期自动移出名单恢复调用", parked: st }, null, 2))
  } catch {}
}
function __rlUpdateParkR(mut) {
  try { // raccoon audit p0 pac & http probe & atomic park v1 (local patch)
    const now = Date.now()
    const p = __rlParkPathR()
    let fresh = null
    try { const j = JSON.parse(readFileSync(p, "utf8")); if (j && typeof j === "object" && !Array.isArray(j)) fresh = j } catch {}
    const base = fresh || globalThis.__rlParkCacheR?.data || {}
    const next = { ...base, raccoon: { ...(base.raccoon || {}) }, "trae-cn": { ...(base["trae-cn"] || {}) } }
    const changed = mut(next)
    for (const sec of ["raccoon", "trae-cn"]) {
      for (const k of Object.keys(next[sec])) if (!next[sec][k] || Number(next[sec][k].until) <= now) delete next[sec][k]
    }
    globalThis.__rlParkCacheR = { at: now, data: next }
    if (changed === false) return
    __rlAtomicWriteV1(p, JSON.stringify(next, null, 1))
    __rlWriteStatusV1(next)
  } catch {}
}
function __rlRaccoonKeys(e, v) {
  if (v) return [...new Set([String(v.uid || ""), String(v.phone || ""), "pool:" + String(v.uid || v.access || "").slice(0, 24)].filter(Boolean))]
  const out = [String(e?.key || "")]
  try { const sub = __rSrUidOfV41(e); if (sub) out.push(String(sub)) } catch {}
  if (e?.label) out.push(String(e.label))
  return [...new Set(out.filter(Boolean))]
}
function __rlParkedUntilRaccoon(e) {
  const now = Date.now()
  const j = __rlParkReadR()
  const m = j["raccoon"] || {}
  for (const k of __rlRaccoonKeys(e)) {
    const u = Number(m[k]?.until) || 0
    if (u > now) return u
  }
  return 0
}
function __rlParkRaccoon(e, until, code, reason) {
  const keys = __rlRaccoonKeys(e)
  __rlUpdateParkR((j) => { for (const k of keys) j["raccoon"][k] = { until, at: Date.now(), code: code || 429, reason: String(reason || "").slice(0, 120), label: String(e?.label || "") }; return true })
}
function __rlUnparkRaccoon(e) {
  const keys = __rlRaccoonKeys(e)
  __rlUpdateParkR((j) => { let ch = false; for (const k of keys) if (j["raccoon"][k]) { delete j["raccoon"][k]; ch = true } return ch })
}
async function __rSrPick(pool, sessKey, excludeKeys = new Set(), cleanModel = "", estTokens = 0, maxWaitMs = 0, callOpts = null) { // raccoon antirisk 200109 root fix v2 (local patch)
  // raccoon resilient router retry v1 (local patch): prefer untried accounts, reuse pool accounts when all tried, never bail early on short cooldowns
  const cfg = __rSrCfgV41()
  const maxWait = maxWaitMs > 0 ? Math.min(maxWaitMs, __rSrCfg.queueTimeoutMs) : __rSrCfg.queueTimeoutMs
  const deadline = Date.now() + maxWait
  while (true) {
    const h = __rSrReadHealth()
    const now = Date.now()
    const healthyAll0 = pool.filter(e => __rSrHealthy(e, h, now, cleanModel) && __rlParkedUntilRaccoon(e) <= 0)
    const __pb = (h && h.proxyBad && typeof h.proxyBad === "object") ? h.proxyBad : {}
    const healthyAllP = healthyAll0.filter(e => { const p = e && e.proxy ? __rSrPxExtractPortV40(e.proxy) : ""; return !p || !(Number(__pb[p]) > now) })
    const healthyAllBase = healthyAllP.length ? healthyAllP : (healthyAll0.length ? healthyAll0 : []) // raccoon antirisk v3.2 protocol parity + control-plane seal (local patch): never resurrect rate-limited/200109 accounts just because all are cooling
    // raccoon antirisk 200109 root fix v2 (local patch): never send bulk summary jobs onto freshly logged-in (<warmHours) accounts
    const __warmMsV2 = (Number(cfg.newAccountWarmHours) || 0) * 3600e3
    const healthyAll = healthyAllBase.filter(e => {
      // raccoon antirisk 200109 v3 unified guard (local patch): warm check by JWT iat + firstSeenAt, not firstSeenAt alone.
      return !__rSrIsWarmAccountV3(e, h, now, Number(cfg.newAccountWarmHours)) || !callOpts?.isBulk || !!callOpts?.isSummary
    })
    // raccoon antirisk 200109 v3 unified guard (local patch): never re-pick an account already failed in this request (eliminates 10x retry hammering on a single account).
    const healthy = healthyAll.filter(e => !excludeKeys.has(e.key))
    if (!healthy.length) {
      let soonest = Infinity
      for (const e of pool) {
        const a = h?.accounts?.[e.key] || {}
        for (const ts of [Number(a.bannedUntil) || 0, Number(a.coolUntil) || 0]) {
          if (ts > now && ts < soonest) soonest = ts
        }
        if (cleanModel && h?.modelCool) {
          const mts = Number(Math.max(Number(h.modelCool[e.key + "::" + cleanModel]) || 0, Number(h.modelCool[e.key + "::" + (cleanModel.endsWith("-p") ? cleanModel.slice(0, -2) : cleanModel + "-p")]) || 0) /* raccoon antirisk v3.4.3 pool & session isolation seal (local patch) */) || 0
          if (mts > now && mts < soonest) soonest = mts
        }
      }
      if (soonest !== Infinity && soonest - now <= 12000 && Date.now() + 200 <= deadline) {
        await new Promise(r => setTimeout(r, 250))
        continue
      }
      return null
    }
    const idleEnough = (e) => {
      const k = e.key
      // raccoon interactive concurrency unlimited (local patch): normal interactive requests skip local concurrency/gap/hourly/budget throttling; only background bulk jobs stay paced.
      if (!callOpts?.isBulk) return true
      // raccoon compaction rescue 1.0.6: user-facing context compaction is part of the interactive turn,
      // never gate it behind background bulk 20s-gap / 6-per-10m caps (which caused compaction timeouts & context loss).
      // Still bound per-account concurrency to a sane ceiling so parallel sessions fan out across pool accounts.
      if (callOpts?.isSummary === true) {
        return (__rSrSt.inFlight[k] || 0) < 4
      }
      const __isSummaryJobV104 = callOpts?.isSummary === true
      const __inFlightCapV104 = __isSummaryJobV104 ? 2 : 1
      if ((__rSrSt.inFlight[k] || 0) >= __inFlightCapV104) return false
      if (callOpts?.isBulk) {
        const __lastB = Number((__rSrSt.bulkLastAt || {})[k] || 0)
        const __gapMsV104 = __isSummaryJobV104 ? 2000 : (Number(cfg.bulkMinGapMs) || 20000)
        if (now - __lastB < __gapMsV104) return false
        const __bh = ((__rSrSt.bulkHist || {})[k] || []).filter(x => now - x[0] < 600000)
        const __maxCompactsV104 = __isSummaryJobV104 ? 30 : (Number(cfg.bulkMaxCompacts10m) || 6)
        if (__bh.length >= __maxCompactsV104) return false
      }
      const hrCount = (__rSrSt.recent[k] || []).filter(t => now - t < 3600000).length
      // raccoon antirisk 200109 v3 unified guard (local patch): hourly ceiling can never be disabled by a 0 config value; warm accounts capped at 15/h and >=10s gap.
      const __hCap = Number(__rSrCfg.maxHourlyPerAccount) > 0 ? Number(__rSrCfg.maxHourlyPerAccount) : 90
      const __warmHrs = Number(cfg.newAccountWarmHours) || 24
      const __isWarmNow = __rSrIsWarmAccountV3(e, h, now, __warmHrs)
      if (__isWarmNow) {
        if ((Number(__rSrSt.inFlight[k]) || 0) >= 1) return false
        if (hrCount >= 15) return false
        if (now - Number((__rSrSt.lastStart || {})[k] || 0) < 10000) return false
      }
      if (hrCount >= __hCap) return false
      return __rSrBudgetCheckV41(k, estTokens, now, h).ok
    }
    const ready = healthy.filter(idleEnough)
    if (ready.length) {
      const stickKey = __rSrSt.sticky.get(sessKey)
      const stickE = stickKey ? ready.find(e => e.key === stickKey) : null
      const sorted = ready.slice().sort((a, b) => (__rSrSt.inFlight[a.key] || 0) - (__rSrSt.inFlight[b.key] || 0))
      const chosen = stickE || sorted[Math.floor(Math.random() * Math.min(3, sorted.length))]
      __rSrAcquire(chosen)
      __rSrSt.sticky.set(sessKey, chosen.key)
      if (__rSrSt.sticky.size > 500) __rSrSt.sticky.delete(__rSrSt.sticky.keys().next().value)
      return chosen
    }
    if (Date.now() + 120 > deadline) return null
    await new Promise(r => setTimeout(r, 120))
  }
}
function __rSrAcquire(e) {
  const k = e.key, now = Date.now()
  __rSrSt.inFlight[k] = (__rSrSt.inFlight[k] || 0) + 1
  __rSrSt.lastStart[k] = now
  const jitter = 0.75 + Math.random() * 0.75
  __rSrSt.nextAllowedAt[k] = now + Math.round(__rSrCfg.minGapMs * jitter)
  __rSrSt.recent[k] = (__rSrSt.recent[k] || []).filter(t => now - t < 3600000)
  __rSrSt.recent[k].push(now)
}
function __rSrRelease(e) {
  const k = e.key
  __rSrSt.inFlight[k] = Math.max(0, (__rSrSt.inFlight[k] || 1) - 1)
}

function __rSrJwtSubV38(tok) { try { const b = String(tok).split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); const j = JSON.parse(Buffer.from(b, "base64").toString("utf8")); return j.sub || j.uid || "" } catch { return "" } }
function __rSrUidOfV41(entry) { return __rSrJwtSubV38(entry.token) || String(entry.key || "pool") }
function __rSrSessIdV41(entry, sessKey) {
  const mix = __rSrUidOfV41(entry) + "|" + sessKey
  let h1 = 0, h2 = 0x811c9dc5
  for (let i = 0; i < mix.length; i++) { const c = mix.charCodeAt(i); h1 = ((h1 << 5) - h1 + c) | 0; h2 = Math.imul(h2 ^ c, 16777619) | 0 }
  const hex = ((h1 >>> 0).toString(16) + (h2 >>> 0).toString(16)).slice(0, 8).padStart(8, "0")
  return "sess-0-" + hex
}

// raccoon fixed max_tokens v1 (local patch)
function __rSrFixedMaxTokensV1(cleanModel) {
  const defaults = { "*": 100000, "sn-minimax-m4": 262144, "sn-sensenova-6-8-flash-lite": 65536 } // raccoon antirisk v3.3 final root seal (local patch)
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    if (!globalThis.__rSrMtCache || Date.now() - globalThis.__rSrMtCacheAt > 5000) {
      try { globalThis.__rSrMtCache = JSON.parse(readFileSync(cfgDir + "/raccoon-max-tokens.json", "utf8")) } catch { globalThis.__rSrMtCache = defaults }
      globalThis.__rSrMtCacheAt = Date.now()
    }
    const j = globalThis.__rSrMtCache || defaults
    const v = Number(j[cleanModel] ?? j["*"] ?? 100000)
    return Number.isFinite(v) && v >= 256 ? Math.floor(v) : 100000
  } catch { return defaults[cleanModel] || defaults["*"] }
}

// raccoon antirisk 200109 root fix v2 (local patch)
function __rSrUuidSessionV2(hostSess, uid, sessKey) {
  const s = String(hostSess || "").trim()
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return s.toLowerCase()
  const seed = "raccoon-sess|" + String(uid || "") + "|" + String(s || sessKey || "default")
  if (typeof uuidish === "function") return uuidish(seed)
  let h1 = 0, h2 = 0x811c9dc5
  for (let i = 0; i < seed.length; i++) { const c = seed.charCodeAt(i); h1 = ((h1 << 5) - h1 + c) | 0; h2 = Math.imul(h2 ^ c, 16777619) | 0 }
  const hex = (((h1 >>> 0).toString(16) + (h2 >>> 0).toString(16)) + "0123456789abcdef").repeat(3).slice(0, 32)
  return hex.slice(0,8) + "-" + hex.slice(8,12) + "-4" + hex.slice(13,16) + "-8" + hex.slice(17,20) + "-" + hex.slice(20,32)
}
/* Host compaction prompts aligned with internal/gateway/compacting.go (compactLead=2048) - raccoon antirisk v3.4.5 round2 seal (local patch) - raccoon antirisk v3.4.7 comprehensive seal (local patch) */
const COMPACT_LEAD_V347 = 2048
const COMPACT_SYSTEMS_V347 = [
  "You are a helpful AI assistant tasked with summarizing conversations.",
  "You are a context summarization agent.",
  "You are a context summarization assistant.",
  "You are a specialized system component responsible for distilling chat history into a structured XML <state_snapshot>",
  "You are the component that summarizes a conversation when its context window is about to overflow.",
  "You are a context compaction engine. Your summary will REPLACE the original messages in the conversation context window.",
  "You are a helpful assistant that compacts conversation context.",
  "You are compacting a long conversation so it can continue WITHOUT losing context.",
  "You are UPDATING an existing conversation summary with new activity so the conversation can continue WITHOUT losing context.",
  "Write a tier-1 compression summary",
]
const COMPACT_ASKS_V347 = [
  { ask: "Your task is to create a detailed summary of the conversation so far", opens: "" },
  { ask: "You are performing a CONTEXT CHECKPOINT COMPACTION.", opens: "" },
  { ask: "You are now given a task to compact this conversation context", opens: "" },
  { ask: "END OF CONVERSATION TO COMPACT.", opens: "Compact this conversation into a context summary:" },
  { ask: "Merge the previous summary with the new conversation.", opens: "" },
  { ask: "Here is the full conversation to compact.", opens: "" },
  { ask: "You are now acting as a compaction engine for this AI coding assistant.", opens: "" },
]
const COMPACT_EXACT_START_RE_V345 = /^(You are performing a CONTEXT CHECKPOINT COMPACTION\b|Your task is to create a detailed summary of the conversation so far\b|You are now acting as a compaction engine\b|Write a tier-1 compression summary\b)/
function __rSrCallerInfoV2(h0, parsedBody) { // raccoon antirisk 200109 v3 unified guard (local patch)
  let agent = "", agentName = ""
  try {
    const dec = (v) => { try { return decodeURIComponent(v || "") } catch { return String(v || "") } }
    agent = dec(h0.get("x-magpie-caller-agent") || "").toLowerCase()
    agentName = dec(h0.get("x-magpie-caller-name") || "").toLowerCase()
    const allHdr = (h0.get("user-agent") || "").toLowerCase()
    if (!agent && /billion-context/.test(allHdr)) agent = "billion-context"
  } catch {}
  const msgs = Array.isArray(parsedBody?.messages) ? parsedBody.messages : []
  const hasTools = Array.isArray(parsedBody?.tools) && parsedBody.tools.length > 0
  const txt = (c) => typeof c === "string" ? c : (Array.isArray(c) ? c.map(x => (x && typeof x.text === "string") ? x.text : "").join(" ") : (c == null ? "" : String(c)))
  let __sysV347 = ""
  for (const m of msgs) { if (m && m.role === "system") { __sysV347 = txt(m.content); break } }
  if (!__sysV347 && typeof parsedBody?.instructions === "string") __sysV347 = parsedBody.instructions
  const __sysLeadV347 = __sysV347.trimStart().slice(0, COMPACT_LEAD_V347)
  let __hostCompactV347 = false
  for (const p of COMPACT_SYSTEMS_V347) { if (__sysLeadV347.startsWith(p)) { __hostCompactV347 = true; break } }
  if (COMPACT_EXACT_START_RE_V345.test(__sysLeadV347)) __hostCompactV347 = true
  let __lastUserMsgObjV347 = null
  for (let i = msgs.length - 1; i >= 0; i--) { if (msgs[i] && msgs[i].role === "user") { __lastUserMsgObjV347 = msgs[i]; break } }
  const __lastUserFullV347 = __lastUserMsgObjV347 ? txt(__lastUserMsgObjV347.content) : ""
  if (!__hostCompactV347 && __lastUserMsgObjV347) {
    const __partsV347 = Array.isArray(__lastUserMsgObjV347.content)
      ? __lastUserMsgObjV347.content.filter(p => p && (p.type === "text" || typeof p.text === "string")).map(p => String(p.text || ""))
      : [__lastUserFullV347]
    outerAskV347: for (const __pt of __partsV347) {
      const __trimPt = __pt.trimStart()
      for (const a of COMPACT_ASKS_V347) {
        if (!a.opens) {
          if (__trimPt.startsWith(a.ask)) { __hostCompactV347 = true; break outerAskV347 }
        } else if (__trimPt.startsWith(a.opens) && __pt.includes(a.ask)) {
          __hostCompactV347 = true; break outerAskV347
        }
      }
    }
  }
  const __headFirstOnly = String(msgs[0]?.content ? (typeof msgs[0].content === "string" ? msgs[0].content : JSON.stringify(msgs[0].content)) : "").slice(0, 800)
  const SUM_PROMPT_RE = /(summariz(e|ing) the conversation|summary of the conversation|create a (detailed |concise )?summary|write a (detailed )?summary|your task is to create a.*summary|previous conversation|compress(ed|ing)? (the )?conversation|对话摘要|压缩.*上下文|总结以上对话|摘要任务)/i
  const __onlySysAndOneUser = !hasTools && (msgs.length <= 2 || (msgs.length <= 4 && msgs.filter((m) => m?.role === "user").length === 1 && /(总结|摘要|summar)/i.test(__headFirstOnly.slice(0, 400))))
  const looksSummaryShort = __onlySysAndOneUser && SUM_PROMPT_RE.test(__headFirstOnly)
  const STRICT_SUM_RE = /(summariz(e|ing) (the|this|our) (conversation|discussion)|write a (concise|detailed|brief)? ?summary of|create a (detailed|concise|structured)? ?summary of|previous conversation summary|summary (from|of) the conversation history|对话摘要|压缩上下文|总结以上对话)/i
  const looksSummaryTail = !hasTools && msgs.length <= 4 && msgs.filter((m) => m?.role === "user").length <= 1 && STRICT_SUM_RE.test(__lastUserFullV347.trimStart().slice(0, COMPACT_LEAD_V347)) && /(总结|摘要|summariz|summary)/i.test(__lastUserFullV347.trimStart().slice(0, 150))
  const bulkByCaller = /(billion-context|summarizer|context-summary|context-compact|compact-bot|auto-compact|memory-distill|memory-consolidation|memory_consolidation|memgen|thread[-_]?sample|advisor|title[-_]?generat)/.test(agent) || /(billion-context|memory distillation|记忆蒸馏)/.test(agentName)
  const isMemoryAgent = agent === "memory" || agent.startsWith("memory-") || agent === "distill" || agent.includes("memory_consolidation") || agent.includes("memgen")
  const isTitleAgent = /title[-_]?generat/.test(agent)
  const __exactLeadV347 = COMPACT_EXACT_START_RE_V345.test(__lastUserFullV347.trimStart().slice(0, COMPACT_LEAD_V347))
  const isSummary = __hostCompactV347 || __exactLeadV347 || looksSummaryShort || looksSummaryTail
  // Keep official isBulk/callKind="context_summary" reporting to vendor (matches official client profile);
  // local queue throttling treats context_summary (user compaction) separately in idleEnough/pick.
  const isBulk = isSummary || bulkByCaller || isMemoryAgent || isTitleAgent
  const callKind = isSummary ? "context_summary" : (isMemoryAgent ? "memory_extract" : (isTitleAgent ? "title_generate" : ""))
  return { agent, agentName, isBulk, callKind, isSummary, isMemory: isMemoryAgent }
}

// raccoon antirisk 200109 v3 unified guard (local patch)
function __rSrJwtIatMsV3(tok) {
  try {
    const p = String(tok || "").split(".")[1]
    if (!p) return 0
    const cl = JSON.parse(Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
    const iat = Number(cl?.iat || 0)
    return iat > 1500000000 ? iat * 1000 : 0
  } catch { return 0 }
}
// Account age is measured from the EARLIEST reliable evidence of when this account session started being used here:
// min(health.firstSeenAt, JWT.iat) when both exist, else whichever exists, else Infinity (unknown legacy pool entry treated as old ONLY when token was not freshly issued).
// raccoon 200114 model-only + real created-at warm v3.1 (local patch)
const __rCrCreatedAtStateV31 = { at: 0, map: null, inflight: new Set() }
function __rSrCreatedAtCachePathV31() {
  const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  return cfg + "/raccoon-acct-created-at.json"
}
function __rSrCreatedAtMapV31() {
  if (__rCrCreatedAtStateV31.map && Date.now() - __rCrCreatedAtStateV31.at < 30000) return __rCrCreatedAtStateV31.map
  let m = {}
  try { m = JSON.parse(readFileSync(__rSrCreatedAtCachePathV31(), "utf8")) || {} } catch {}
  __rCrCreatedAtStateV31.map = m
  __rCrCreatedAtStateV31.at = Date.now()
  return m
}
function __rSrFetchCreatedAtBgV31(uid, token) {
  if (!uid || !token || __rCrCreatedAtStateV31.inflight.has(uid)) return
  __rCrCreatedAtStateV31.inflight.add(uid)
  Promise.resolve().then(async () => {
    try {
      const data = await apiGetJson("/api/web/auth/v1/user_info", token)
      const ca = data?.data?.created_at || data?.created_at
      const ms = ca ? Date.parse(ca) : NaN
      if (Number.isFinite(ms) && ms > 946684800000) {
        const p = __rSrCreatedAtCachePathV31()
        let m = {}
        try { m = JSON.parse(readFileSync(p, "utf8")) || {} } catch {}
        m[uid] = ms
        writeFileSync(p, JSON.stringify(m, null, 2), "utf8")
        __rCrCreatedAtStateV31.map = m
        __rCrCreatedAtStateV31.at = Date.now()
      }
    } catch {} finally { __rCrCreatedAtStateV31.inflight.delete(uid) }
  })
}
function __rSrAcctFirstMsV3(entry, h, now) {
  try {
    const uid = String(__rSrUidOfV41(entry) || (entry?.token ? (__rSrJwtSubV38(entry.token) || "") : ""))
    if (uid) {
      const cm = __rSrCreatedAtMapV31()
      const cms = Number(cm[uid] || 0)
      if (cms > 946684800000) return cms
      if (entry?.token) __rSrFetchCreatedAtBgV31(uid, entry.token)
    }
  } catch {}
  const cand = []
  try {
    const hk = (h?.accounts && (h.accounts[entry.key] || h.accounts["pool:" + String(__rSrUidOfV41(entry) || "").slice(0, 24)])) || {}
    const fs1 = Number(hk.firstSeenAt || 0)
    if (fs1 > 1500000000000) cand.push(fs1)
  } catch {}
  const iatMs = __rSrJwtIatMsV3(entry.token)
  if (iatMs > 0) cand.push(iatMs)
  if (iatMs > 0 && (now - iatMs) < 48 * 3600e3) return iatMs
  return cand.length ? Math.min(...cand) : 0
}
function __rSrIsWarmAccountV3(entry, h, now, warmHours) {
  if (!(warmHours > 0)) return false
  const firstMs = __rSrAcctFirstMsV3(entry, h, now)
  if (!firstMs) return false
  return (now - firstMs) < warmHours * 3600e3
}
function __rSrStampFirstSeenV2(pool) {
  try {
    const h = __rSrReadHealth(); h.accounts = h.accounts || {}
    let changed = false
    const now = Date.now()
    for (const e of (pool || [])) {
      if (!e || !e.key) continue
      const a = h.accounts[e.key] || {}
      if (!Number(a.firstSeenAt)) { h.accounts[e.key] = { ...a, firstSeenAt: now, label: a.label || e.label || "", updatedAt: now }; changed = true }
    }
    if (changed) __rSrSaveHealthNow(h)
  } catch {}
}
function __rSrNoteBulkStartV2(key, estTok, isBulk) {
  if (!isBulk) return
  try {
    __rSrSt.bulkLastAt = __rSrSt.bulkLastAt || {}
    __rSrSt.bulkHist = __rSrSt.bulkHist || {}
    const now = Date.now()
    __rSrSt.bulkLastAt[key] = now
    const arr = (__rSrSt.bulkHist[key] || []).filter(x => now - x[0] < 600000)
    arr.push([now, Number(estTok) || 0])
    __rSrSt.bulkHist[key] = arr
  } catch {}
}
function __rSrLimited429V2(bodyStr, retryAfterSec) {
  return new Response(bodyStr, { status: 429, headers: { "Content-Type": "application/json", "Retry-After": String(retryAfterSec) } })
}
async function __rSrUpstream(entry, cleanModel, parsedBody, sessKey, callerSig, timeoutMs = 60000, callOpts = null) { // raccoon antirisk v3.4 official parity root seal (local patch)
  // raccoon upstream parity speed v1 (local patch)
  // raccoon thinking integrity + probe isolation v1 (local patch)
  const __coV34 = callOpts && typeof callOpts === "object" ? callOpts : {}
  const origin = (process.env.RACCOON_MAIN_SITE_URL || "https://www.xiaohuanxiong.com").replace(/\/+$/, "")
  const url = origin + "/api/web/llm/v2/chat/completions"
  const headers = new Headers(clientChatHeaders())
  headers.set("Authorization", "Bearer " + entry.token)
  headers.set("X-Stainless-Arch", "x64")
  headers.delete("Cache-Control")
  headers.delete("x-client-device-id")
  // Official unified_thinking_params uses raccoon_thinking_level OR nothing; never reasoning_effort on raccoon.
  const __ckHdrV345 = String(__coV34.callKind || (__coV34.summary === true ? "context_summary" : "") || "") /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  if (__ckHdrV345 === "context_summary" || __ckHdrV345 === "memory_extract" || __ckHdrV345 === "title_generate") headers.set("X-RACCOON-Call-Kind", __ckHdrV345)
  else headers.delete("X-RACCOON-Call-Kind")

  const __hInV2 = __coV34.headers instanceof Headers ? __coV34.headers : new Headers(__coV34.headers || {})
  const uid = __rSrUidOfV41(entry)
  let __sessRaw = ""
  try { if (typeof sessionFromHeaders === "function") __sessRaw = sessionFromHeaders(__hInV2) || "" } catch {} /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  if (!__sessRaw && (__ckHdrV345 === "context_summary" || __ckHdrV345 === "memory_extract") && Array.isArray(parsedBody?.messages)) {
    for (const __mP of parsedBody.messages) {
      if (__mP && __mP.role === "user") {
        const __tP = typeof __mP.content === "string" ? __mP.content : (() => { try { return JSON.stringify(__mP.content || "") } catch { return "" } })()
        if (!COMPACT_EXACT_START_RE_V345.test(__tP.slice(0, 400))) { __sessRaw = __tP; break }
      }
    }
    if (__sessRaw && typeof derivedSessionOf === "function") {
      try { __sessRaw = derivedSessionOf(String(uid || "") + "\u0000" + __sessRaw) } catch {}
    }
  }
  if (!__sessRaw) { try { if (typeof sessionFor === "function") __sessRaw = sessionFor(__hInV2, parsedBody, uid) } catch {} }
  if (!__sessRaw) {
    try { __sessRaw = __hInV2.get("x-magpie-session") || __hInV2.get("x-raccoon-session-id") || "" } catch {}
  }
  const __sessHdr = __rSrUuidSessionV2(__sessRaw || sessKey, uid, sessKey)
  headers.set("X-RACCOON-Session-ID", __sessHdr)

  // Turn-ID: host turn header if a valid UUID, else deterministic UUIDv7-shaped from (session + last user text)
  // so tool-call steps of one turn share one turn_id and a new user message starts a new turn_id.
  const __turnId = (() => { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
    try {
      const ht = String(__coV34.hostTurnId || __hInV2.get("x-raccoon-turn-id") || "").trim()
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ht)) return ht.toLowerCase()
    } catch {}
    const msgs = Array.isArray(parsedBody?.messages) ? parsedBody.messages : []
    let lastUserTxt = "", uCnt = 0
    for (let i = 0; i < msgs.length; i++) {
      if (msgs[i] && msgs[i].role === "user") {
        uCnt++
        lastUserTxt = typeof msgs[i].content === "string" ? msgs[i].content : (() => { try { return JSON.stringify(msgs[i].content) } catch { return "" } })()
      }
    }
    const st = globalThis.__raccoonTurnV7State || (globalThis.__raccoonTurnV7State = new Map())
    const sessKeyV = String(__sessHdr || "")
    const seedSig = String(uCnt) + "|" + lastUserTxt.slice(0, 4000)
    let ent = st.get(sessKeyV)
    if (!ent || ent.seedSig !== seedSig) {
      const ms = Math.max(Date.now(), Number(ent?.ms || 0) + 1)
      const b = Buffer.from(createHash("sha256").update(sessKeyV + "|turn|" + seedSig).digest().subarray(0, 16))
      const hi = Math.floor(ms / 16777216), lo = ms % 16777216
      b[0] = (hi >>> 16) & 255; b[1] = (hi >>> 8) & 255; b[2] = hi & 255
      b[3] = (lo >>> 16) & 255; b[4] = (lo >>> 8) & 255; b[5] = lo & 255
      b[6] = (b[6] & 0x0f) | 0x70
      b[8] = (b[8] & 0x3f) | 0x80
      ent = { ms, seedSig, hex: b.toString("hex") }
      st.set(sessKeyV, ent)
      if (st.size > 4000) st.delete(st.keys().next().value)
    }
    const s0 = ent.hex
    return s0.slice(0, 8) + "-" + s0.slice(8, 12) + "-" + s0.slice(12, 16) + "-" + s0.slice(16, 20) + "-" + s0.slice(20, 32)
  })()
  headers.set("X-RACCOON-Turn-ID", __turnId)

  // X-RACCOON-Title: official default 'Box-Agent' (non-ASCII as UTF-8 bytes via latin1 header string in Bun)
  try {
    let __titleV34 = "Box-Agent"
    const htTitle = __hInV2.get("x-raccoon-title") || __hInV2.get("x-magpie-session-title") || ""
    if (htTitle && htTitle.trim()) __titleV34 = htTitle.trim().slice(0, 80)
    const bytes = new TextEncoder().encode(__titleV34)
    let bin = ""
    for (const b of bytes) bin += String.fromCharCode(b)
    headers.set("X-RACCOON-Title", bin)
  } catch {}

  // Model-specific output limits from official model-profiles.json + per-account catalog output cap.
  const __profileCapV34 = (() => {
    const m = String(cleanModel || "").toLowerCase()
    if (m === "sn-minimax-m4") return 240000
    if (m === "sn-sensenova-6-8-flash-lite") return 65536
    return 100000
  })()
  const __catalogOutCapV34 = (() => {
    try {
      const own = __rSrOwnCatalogModelsV34(entry)
      const hit = (own || []).find((x) => x && (String(x.id) === String(cleanModel) || String(x.id) === String(cleanModel) + "-p"))
      if (hit && Number(hit.output) > 0 && (typeof outputsNamed === "undefined" || outputsNamed.has(hit))) return Number(hit.output)
    } catch {}
    return __profileCapV34
  })()
  const __capOutV34 = Math.min(__profileCapV34, __catalogOutCapV34 || __profileCapV34)
  const __reqMtRawV34 = Number(parsedBody?.max_tokens ?? parsedBody?.max_completion_tokens)
  const __callerMtV34 = (Number.isFinite(__reqMtRawV34) && __reqMtRawV34 > 0) ? Math.floor(__reqMtRawV34) : 0
  // Honor caller's requested max_tokens within model ceiling; default (omitted) = 100000 per official model_catalog (never 80000 legacy).
  const __defaultCapV34 = (String(cleanModel || "").toLowerCase() === "sn-sensenova-6-8-flash-lite") ? 65536 : 100000
  let __mtWantedV34 = __callerMtV34 > 0 ? Math.min(__callerMtV34, __capOutV34) : Math.min(__defaultCapV34, __capOutV34)
  // Context-fit guard uses base64-free estimate and never crushes below 32768 (thinking needs room; upstream rejects true overflow cleanly).
  const __roomMaxV34 = (() => {
    try {
      const __ctxW = (() => {
        try {
          const own = __rSrOwnCatalogModelsV34(entry)
          const m = (own || []).find((x) => x?.id === cleanModel || x?.id === String(cleanModel || '') + '-p')
          if (m && Number(m.context) > 0) return Number(m.context)
        } catch {}
        return 512000
      })()
      const __left = __ctxW - __rSrEstTokensV41(parsedBody) - 8192
      return __left >= 32768 ? __left : 32768
    } catch { return __mtWantedV34 }
  })()
  if (__callerMtV34 > 32768 || __callerMtV34 === 0) __mtWantedV34 = Math.max(32768, Math.min(__mtWantedV34, __roomMaxV34))

  // Build STRICT whitelist body (never spread parsedBody: drops temperature, top_p, metadata, reasoning,
  // prompt_cache_key, store, user, service_tier, tool_choice, parallel_tool_calls, stream_options junk, etc.)
  const body = { model: cleanModel }
  const __srcMsgs = Array.isArray(parsedBody?.messages) ? parsedBody.messages : []
  const __cleanMsgsV34 = []
  let __seenNonSysV35 = false
  for (const m of __srcMsgs) {
    if (!m || typeof m !== "object") continue
    let role = String(m.role || "user")
    if (role === "developer") role = "system"
    if (!["system", "user", "assistant", "tool"].includes(role)) continue
    if (role === "system") {
      if (!__seenNonSysV35) { /* leading system stays system */ }
      else role = "system_reminder"
    } else __seenNonSysV35 = true
    const outM = { role: role === "system_reminder" ? "user" : role }
    if (role === "tool" && m.tool_call_id !== undefined) outM.tool_call_id = String(m.tool_call_id)
    if (m.name !== undefined && (role === "tool" || role === "user")) outM.name = String(m.name)
    let content = m.content
    if (Array.isArray(content)) {
      const conv = []
      for (const b of content) {
        if (!b || typeof b !== "object") { if (typeof b === "string") conv.push({ type: "text", text: b }); continue }
        const bt = String(b.type || "").toLowerCase()
        if (bt === "text" || bt === "input_text") conv.push({ type: "text", text: String(b.text ?? "") })
        else if (bt === "image_url" || bt === "input-image" || bt === "image") {
          const url = b.image_url?.url || b.url || (b.data ? "data:" + (b["media-type"] || b.media_type || "image/png") + ";base64," + b.data : "")
          if (url) conv.push({ type: "image_url", image_url: { url: String(url) } })
        }
      }
      content = conv
    }
    if (role === "assistant") {
      outM.content = content === undefined || content === null ? "" : content
      if (Array.isArray(m.tool_calls) && m.tool_calls.length) {
        outM.tool_calls = m.tool_calls.map((tc) => {
          const fn = tc?.function || {}
          return { id: String(tc?.id || ""), type: "function", function: { name: String(fn.name || ""), arguments: typeof fn.arguments === "string" ? fn.arguments : JSON.stringify(fn.arguments || {}) } }
        })
      }
      // Official replay reasoning: reasoning_content for raccoon gateway models (no bare reasoning alias conflict)
      let rc = typeof m.reasoning_content === "string" ? m.reasoning_content : (typeof m.reasoning === "string" ? m.reasoning : "")
      if (!rc && Array.isArray(m.reasoning_details)) {
        rc = m.reasoning_details.map((d) => (d && typeof d.text === "string" ? d.text : "")).join("")
      }
      if (rc && rc.trim()) outM.reasoning_content = rc
      // 不再注入中文占位句污染对话（空 assistant 保持空字符串）
    } else {
      outM.content = content === undefined || content === null ? "" : content
    }
    if (role === "system_reminder") {
      const __t = typeof outM.content === "string" ? outM.content : (Array.isArray(outM.content) ? outM.content.map((b) => b?.text || "").join("\n") : "")
      outM.content = "<system-reminder>\n" + __t + "\n</system-reminder>"
    }
    // merge adjacent leading system messages into one
    if (outM.role === "system" && __cleanMsgsV34.length && __cleanMsgsV34[__cleanMsgsV34.length - 1].role === "system") {
      const prev = __cleanMsgsV34[__cleanMsgsV34.length - 1]
      const pt = typeof prev.content === "string" ? prev.content : JSON.stringify(prev.content)
      const ct = typeof outM.content === "string" ? outM.content : JSON.stringify(outM.content)
      prev.content = pt + "\n\n" + ct
      continue
    }
    __cleanMsgsV34.push(outM)
  }
  body.messages = __cleanMsgsV34
  if (parsedBody?.stream === true) {
    body.stream = true
    body.stream_options = { include_usage: true }
  }
  const __useMaxCompV34 = __coV34.forceMaxCompletion === "mct" ? true : __coV34.forceMaxCompletion === "tokens" ? false : (__coV34.forceMaxCompletion === true || __rSrMaxCompBindV34.has(String(cleanModel).toLowerCase())) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
  try { __coV34.__sentMct = !!__useMaxCompV34 } catch {} /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  globalThis.__lastSentMctV343 = !!__useMaxCompV34
  if (__useMaxCompV34) body.max_completion_tokens = __mtWantedV34
  else body.max_tokens = __mtWantedV34
  if (Array.isArray(parsedBody?.tools) && parsedBody.tools.length) {
    body.tools = parsedBody.tools.filter((t) => t && t.type === "function" && t.function && t.function.name).map((t) => ({
      type: "function",
      function: { name: String(t.function.name), ...(t.function.description ? { description: String(t.function.description) } : {}), parameters: (t.function.parameters && typeof t.function.parameters === "object") ? t.function.parameters : { type: "object", properties: {} } },
    }))
    if (body.tools.length) { try { objectParams(body) } catch {} } else delete body.tools
  }

  // Thinking level: official unified_thinking_params parity.
  // Priority: explicit reasoning_effort > x-magpie-effort header > caller raccoon_thinking_level > (nothing -> omit, use server default_level).
  try {
    const __thRawEff = typeof parsedBody?.reasoning_effort === "string" && parsedBody.reasoning_effort.trim() !== "" ? parsedBody.reasoning_effort.trim() : ""
    let __hdrEff = ""
    try { __hdrEff = String(__coV34.effort || __hInV2.get("x-magpie-effort") || __hInV2.get("x-magpie-thinking-effort") || "").trim() } catch {}
    const __hdrEffClean = __hdrEff && !/^(none-|adaptive-)/i.test(__hdrEff) ? __hdrEff : ""
    const __bodyLv = typeof parsedBody?.raccoon_thinking_level === "string" ? parsedBody.raccoon_thinking_level.trim() : ""
    const __thCap = __rSrThinkingCapForModelV34(entry, cleanModel)
    let __lvOut = null
    const __normLv = (lv) => {
      if (!lv || typeof lv !== "string") return null
      const s0 = lv.trim().toLowerCase()
      if (s0 === "off" || s0 === "none" || s0 === "disabled") return __thCap && __thCap.canDisable === false ? "level_1" : "off"
      if (/^level_\d+$/.test(s0)) {
        if (!__thCap || !__thCap.levels.length) return s0
        if (__thCap.levels.some((l) => l.value.toLowerCase() === s0)) return s0
        return __pickClosestLevelV34(s0, __thCap)
      }
      if (/^\d+$/.test(s0)) return __pickClosestLevelV34("level_" + s0, __thCap)
      if (!__thCap) {
        const fallbackMap = { minimal: "level_1", low: "level_2", medium: "level_3", high: "level_4", max: "level_5", xhigh: "level_5" }
        return fallbackMap[s0] || null
      }
      try { return levelForEffort(s0, __thCap) || null } catch { return null }
    }
    if (__thRawEff) __lvOut = __normLv(__thRawEff)
    else if (__hdrEffClean) __lvOut = __normLv(__hdrEffClean)
    else if (__bodyLv) __lvOut = __normLv(__bodyLv)
    if (__lvOut) body.raccoon_thinking_level = __lvOut
  } catch {}

  // Resolve this account's own model spelling (-p vs bare) from THIS account's catalog ONLY (never another account's catalog).
  try {
    const own = __rSrOwnCatalogModelsV34(entry)
    if (own && own.length) {
      const ids = own.map((m) => String(m?.id || ""))
      if (!ids.includes(cleanModel)) {
        const other = cleanModel.endsWith("-p") ? cleanModel.slice(0, -2) : cleanModel + "-p"
        if (ids.includes(other)) body.model = other
      }
    }
  } catch {}

  const ctrl = new AbortController()
  const onCallerAbort = () => { try { ctrl.abort() } catch {} }
  if (callerSig) { if (callerSig.aborted) ctrl.abort(); else callerSig.addEventListener("abort", onCallerAbort, { once: true }) }
  const timer = setTimeout(() => { try { ctrl.abort(new Error("upstream TTFB timeout")) } catch { ctrl.abort() } }, Math.max(2000, timeoutMs))
  try {
    const __opts = { method: "POST", headers, body: JSON.stringify(body), signal: ctrl.signal } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    const __pxUpV347 = (entry.proxy && !__raccoonAllDirectV5()) ? entry.proxy : ""
    const r = await __v347FetchProxied(url, __pxUpV347, __opts)
    clearTimeout(timer) /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    try { callerSig?.removeEventListener?.("abort", onCallerAbort) } catch {}
    if (!parsedBody?.stream && r.ok) {
      const __ctR = String(r.headers.get("content-type") || "").toLowerCase()
      if (__ctR.includes("json")) {
        let __btTimer348 = null
        let __txR
        try {
          __txR = await Promise.race([ /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
            r.text(),
            new Promise((_, rej) => {
              __btTimer348 = setTimeout(() => { try { r.body?.cancel("nonstream body timeout").catch(() => {}) } catch {} const __eB348 = new Error("nonstream body read timed out"); __eB348.__nonStreamTimeoutV349 = true; rej(__eB348) }, 300000)
            }),
          ])
        } catch (eB) {
          throw eB
        } finally {
          if (__btTimer348) clearTimeout(__btTimer348)
        }
        let __jR = null
        try { __jR = JSON.parse(__txR) } catch {}
        const __cR = Number(__jR?.code ?? __jR?.error?.code ?? 0)
        const __hOut348 = new Headers(r.headers)
        __hOut348.delete("content-length")
        if (__cR === 200003 || __cR === 200009) {
          __hOut348.set("content-type", "application/json")
          return new Response(__txR, { status: __cR === 200009 ? 403 : 401, headers: __hOut348 })
        }
        const __respPre349 = new Response(__txR, { status: r.status, statusText: r.statusText, headers: __hOut348 }) /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
        __respPre349[__v349PreParsedSym] = true
        return __respPre349
      }
    }
    return r
  } catch (e) {
    clearTimeout(timer)
    try { callerSig?.removeEventListener?.("abort", onCallerAbort) } catch {}
    throw e
  }
}
const __rSrMaxCompBindV34 = new Set(["sn-deepseek-v4-pro", "sn-glm-5-2", "sn-glm-5-3-flash", "sn-sensenova-6-8-flash-lite"])
function __pickClosestLevelV34(wantLevel, __thCap) {
  const m = /^level_(\d+)$/.exec(String(wantLevel))
  const want = m ? Number(m[1]) : 1
  const ordered = (__thCap.levels || []).slice().sort((a, b) => (parseInt(String(a.value).replace(/\D/g, ""), 10) || 0) - (parseInt(String(b.value).replace(/\D/g, ""), 10) || 0))
  if (!ordered.length) return null
  const above = ordered.find((l) => (parseInt(String(l.value).replace(/\D/g, ""), 10) || 0) >= want)
  return (above || ordered[ordered.length - 1]).value
}
const __rSrBuiltinThinkingV34 = {
  "sn-minimax-m4": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_2", "level_3", "level_4", "level_5"] },
  "sn-qwen4-max": { supported: true, canDisable: true, defaultLevel: "off", levels: ["level_1", "level_3", "level_5"] },
  "raccoon-090dd3": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_2", "level_3", "level_4", "level_5"] },
  "raccoon-19b265": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_2", "level_3", "level_4", "level_5"] },
  "raccoon-405a1c": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_2", "level_3", "level_4", "level_5"] },
  "sn-sensenova-6-9-flash": { supported: true, canDisable: true, defaultLevel: "off", levels: ["level_1", "level_3", "level_5"] },
  "sn-sensenova-6-8-flash-lite": { supported: true, canDisable: true, defaultLevel: "off", levels: ["level_1", "level_2", "level_4", "level_5"] },
  "sn-glm-5-4": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_3", "level_5"] },
  "sn-glm-5-3-flash": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_3", "level_5"] },
  "sn-kimi-k3-1-pro": { supported: true, canDisable: false, defaultLevel: "level_1", levels: ["level_1", "level_3", "level_5"] },
  "sn-deepseek-v4-1-flash-1017": { supported: true, canDisable: true, defaultLevel: "off", levels: ["level_1", "level_3", "level_5"] },
  "sn-deepseek-v4-1-flash-1214": { supported: true, canDisable: true, defaultLevel: "off", levels: ["level_1", "level_3", "level_5"] },
}
function __rSrThinkingCapForModelV34(entry, cleanModel) {
  let raw = null
  try {
    const own = __rSrOwnCatalogModelsV34(entry)
    if (own && typeof thinkingOf === "function") raw = thinkingOf(cleanModel, own)
  } catch {}
  if (!raw) {
    try {
      const fp = __thCachePathP15()
      const __cj = JSON.parse(__fsNsV39.readFileSync(fp, "utf8"))
      if (__cj && __cj.models) {
        const list = Object.entries(__cj.models).map(([id, thinking]) => ({ id, thinking: __rSrNormThinkingV34(thinking) }))
        raw = typeof thinkingOf === "function" ? thinkingOf(cleanModel, list) : null
      }
    } catch {}
  }
  if (!raw) raw = __rSrBuiltinThinkingV34[String(cleanModel || "").toLowerCase()] || null
  return __rSrNormThinkingV34(raw)
}
// Resolve ONLY this account's own catalog (matching uid / slot accountKey), NEVER another account's catalog.
function __rSrOwnCatalogModelsV34(entry) {
  try {
    const base = llmBase()
    const uid = __rSrJwtSubV38(entry.token) || ""
    const keys = new Set()
    if (uid) keys.add(uid)
    try {
      const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
      const raw = JSON.parse(__fsNsV39.readFileSync(cfgDir + "/plugin-auth.json", "utf8")) || {}
      for (const [k, v] of Object.entries(raw)) {
        if (!v || !v.access) continue
        if ((entry.slotKey && k === entry.slotKey) || (uid && __rSrJwtSubV38(v.access) === uid) || v.access === entry.token) {
          if (typeof accountKeyOf === "function") {
            const ak = accountKeyOf(v)
            if (ak) keys.add(String(ak))
          }
          if (v.uid) keys.add(String(v.uid))
          if (v.accountId) keys.add(String(v.accountId))
        }
      }
    } catch {}
    if (typeof accountKeyOf === "function") {
      try { const akE = accountKeyOf({ uid, access: entry.token }); if (akE) keys.add(String(akE)) } catch {}
    }
    for (const k of keys) {
      const ms = typeof catalogOf === "function" ? catalogOf(k) : null
      if (Array.isArray(ms) && ms.length) return ms
    }
    // Also check direct catalogs map keys under common accountKey forms
    if (typeof catalogs !== "undefined" && catalogs instanceof Map) {
      for (const k of keys) {
        const hit = catalogs.get(base + "\n" + k)
        if (hit && Array.isArray(hit.models) && hit.models.length) return hit.models
      }
    }
  } catch {}
  return null
}

function __rSrParseCodeV41(text) {
  try { const j = JSON.parse(text); const c = j?.error?.code ?? j?.code ?? j?.detail?.code; return { code: String(c ?? ""), json: j } } catch { return { code: "", json: null } }
}
function __rSrIsLocalProxyErrV41(e, entry) {
  const m = String(e?.message || e?.cause?.message || e || "")
  if (!entry?.proxy) return false
  try { const u = new URL(entry.proxy); if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") return false } catch { return false }
  return /ECONNREFUSED|connect ECONN|Unable to connect|Connection refused/i.test(m)
}
function __rSrWriteRootV41(mutator) { // raccoon antirisk v3.4 official parity root seal (local patch)
  try {
    let disk = {}
    try { disk = JSON.parse(readFileSync(__rSrHealthFile(), "utf8")) || {} } catch {}
    const mem = __rSrSt.healthCache || {}
    const base = Object.assign({}, disk, mem)
    const da = disk.accounts || {}, ma = mem.accounts || {}
    const mergedAcc = {}
    for (const k of new Set([...Object.keys(da), ...Object.keys(ma)])) {
      mergedAcc[k] = (Number(ma[k]?.updatedAt || 0) >= Number(da[k]?.updatedAt || 0)) ? Object.assign({}, da[k] || {}, ma[k] || {}) : Object.assign({}, ma[k] || {}, da[k] || {})
    }
    base.accounts = mergedAcc
    mutator(base)
    __rSrSaveHealthNow(base)
  } catch {}
}
// raccoon antirisk v3.4 official parity root seal (local patch): official single-flight renewal via renewToken + exact slot persistence (never raw.raccoon fallback, never cross-provider scan)
async function __rSrOfficialRenewForEntryV34(entry) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  const uid = __rSrUidOfV41(entry)
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const fp = cfgDir + "/plugin-auth.json"
  const FS = __fsNsV39
  const RENEW_LOCK_STALE = 60 * 1000
  let osHost = ""
  try { osHost = (await import("node:os")).hostname() } catch {}
  let nsPid = ""
  try { nsPid = FS.readlinkSync("/proc/self/ns/pid") } catch {}
  const renewHostStr = (osHost + " " + nsPid).trim()
  const alivePid = (pid) => {
    try { process.kill(pid, 0); return true } catch (e) { return e?.code === "EPERM" }
  }
  const sleepMs = (ms) => new Promise((r) => setTimeout(r, ms))
  const lockRenewExact = async (slotKey) => {
    const lockPath = `${fp}.renew-${createHash("sha256").update(String(slotKey)).digest("hex").slice(0, 16)}.lock`
    const me = JSON.stringify({ pid: process.pid, host: renewHostStr, at: Date.now(), n: randomUUID() })
    const start = Date.now()
    for (let wait = 10; ; wait = Math.min(wait * 2, 500)) {
      try {
        FS.writeFileSync(lockPath, me, { flag: "wx", mode: 0o600 })
        return () => { try { if (FS.readFileSync(lockPath, "utf8") === me) FS.unlinkSync(lockPath) } catch {} }
      } catch (e) {
        if (!["EEXIST", "EPERM", "EACCES"].includes(e?.code)) throw e
      }
      let raw = null, h = null, age = 0
      try { raw = FS.readFileSync(lockPath, "utf8"); age = Date.now() - FS.statSync(lockPath).mtimeMs; h = JSON.parse(raw) } catch {}
      const here = h?.host === undefined || h.host === renewHostStr
      const stale = Number.isInteger(h?.pid) ? (here && !alivePid(h.pid)) || Date.now() - Number(h?.at || 0) > RENEW_LOCK_STALE : age > RENEW_LOCK_STALE
      if (raw !== null && stale) {
        try { if (FS.readFileSync(lockPath, "utf8") === raw) FS.unlinkSync(lockPath) } catch {}
        continue
      }
      if (Date.now() - start > 45000) {
        const eT = new Error("renew lock busy on " + slotKey + " (timed out waiting for concurrent renewal)")
        eT.status = 503
        throw eT
      }
      await sleepMs(wait)
    }
  }
  const isRaccoonSlot = (k, v) => k === "raccoon" || k.startsWith("raccoon#") || (v && typeof v === "object" && (v.provider === "raccoon" || String(v.accountId || "").startsWith("Raccoon-")))
  const findSlotIn = (raw) => {
    if (entry.slotKey && raw[entry.slotKey] && isRaccoonSlot(entry.slotKey, raw[entry.slotKey])) {
      const v = raw[entry.slotKey]
      const vsub = __rSrJwtSubV38(v.access || v.refresh || "")
      if (!vsub || !uid || vsub === uid || v.access === entry.token) return { key: entry.slotKey, rec: v }
    }
    let best = null
    for (const [k, v] of Object.entries(raw || {})) {
      if (!v || typeof v !== "object" || !v.access || !v.refresh || v.source === "desktop") continue /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
      if (!isRaccoonSlot(k, v)) continue
      const vsub = __rSrJwtSubV38(v.access)
      if (v.access === entry.token) return { key: k, rec: v }
      if (uid && vsub && vsub === uid) {
        if (!best || Number(v.expires || 0) > Number(best.rec.expires || 0)) best = { key: k, rec: v }
      }
    }
    return best
  }
  const readAuthDisk = () => { try { return JSON.parse(FS.readFileSync(fp, "utf8")) || {} } catch { return {} } }
  const expOfRec = (r) => Number(r?.expires || 0) || __rSrJwtExpMsV34(r?.access || "")
  const publishToken = (slotKey, access, expires, refresh) => {
    try {
      const sub = __rSrJwtSubV38(access) || uid
      if (sub) __rSrSt.tokenOverrideV41[sub] = { access, until: (Number(expires) || (Date.now() + 55 * 60e3)) - 60e3 }
      if (Array.isArray(__rSrSt.cachePool)) {
        for (const e of __rSrSt.cachePool) {
          if (e && (e.slotKey === slotKey || (sub && __rSrJwtSubV38(e.token) === sub))) {
            e.token = access
            if (refresh) e.refresh = refresh
          }
        }
      }
      try { __rSrSt.cachePoolAt = 0 } catch {}
    } catch {}
  }
  const persistExactSlot = async (slotKey, beforeRec, next) => { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    const bodyOut = { ...beforeRec, ...next, type: "oauth", access: next.access, refresh: next.refresh || beforeRec.refresh, expires: Number(next.expires || 0) || __rSrJwtExpMsV34(next.access) }
    for (let attempt = 0; attempt < 3; attempt++) {
      let adopted = null, written = false
      try {
        await __v347UpdateAuthSlots(fp, (cur) => {
          const curRec = cur[slotKey]
          if (!curRec || typeof curRec !== "object") return null // slot removed concurrently -> never resurrect
          const wantSub = __rSrJwtSubV38(bodyOut.access || "") || ""
          const curSub = __rSrJwtSubV38(curRec.access || "") || curRec.uid || ""
          if (wantSub && curSub && wantSub !== curSub) throw new Error("refuse cross-account write on slot " + slotKey)
          if (curRec.refresh && beforeRec.refresh && curRec.refresh !== beforeRec.refresh && curRec.refresh !== bodyOut.refresh) {
            adopted = curRec; return null
          }
          if (curRec.refresh !== beforeRec.refresh && __rSrJwtIatMsV3(curRec.access || "") > __rSrJwtIatMsV3(bodyOut.access || "")) {
            adopted = curRec; return null
          }
          cur[slotKey] = { ...curRec, ...bodyOut }
          written = true
          return cur
        })
        if (adopted) return { ok: true, adoptedRec: adopted }
        if (written) {
          const chkRec = readAuthDisk()[slotKey] || {}
          if (chkRec.refresh !== bodyOut.refresh && chkRec.access !== bodyOut.access) return { ok: false, saved: null }
          return { ok: true, saved: chkRec }
        }
        return { ok: false }
      } catch (eP) {
        if (String(eP?.message || "").includes("refuse cross-account") || String(eP?.message || "").includes("unreadable")) throw eP
        await sleepMs(120 * (attempt + 1))
      }
    }
    return { ok: false }
  }
  const runLocked = async () => {
    const found0 = findSlotIn(readAuthDisk())
    if (!found0 || !found0.rec?.refresh || found0.rec?.source === "desktop") {
      return { ok: false, expired: false, message: "no refreshable Raccoon oauth slot on disk for this account (kept sign-in)" }
    }
    const release = await lockRenewExact(found0.key)
    try {
      const disk = readAuthDisk()
      const curSlot = disk[found0.key] || found0.rec
      const expDisk0 = expOfRec(curSlot)
      const iatCur0 = __rSrJwtIatMsV3(curSlot.access || "")
      const iatEntry0 = __rSrJwtIatMsV3(entry.token || "")
      if (curSlot.access && curSlot.access !== entry.token && (curSlot.refresh !== found0.rec.refresh || (!iatCur0 || !iatEntry0 || iatCur0 >= iatEntry0)) && (!expDisk0 || expDisk0 > Date.now() + 30000)) {
        if (!uid || !__rSrJwtSubV38(curSlot.access) || __rSrJwtSubV38(curSlot.access) === uid) {
          publishToken(found0.key, curSlot.access, expDisk0, curSlot.refresh)
          return { ok: true, access: curSlot.access, expires: expDisk0, slotKey: found0.key, signIn: "renewed", adopted: true }
        }
      }
      if (!curSlot.refresh || curSlot.source === "desktop") { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        return { ok: false, expired: false, message: "slot has no usable refresh_token (kept sign-in)" }
      }
      const __rtK347 = curSlot.refresh /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
      let __sfP347 = __v347RtInflight.get(__rtK347)
      let next
      if (__sfP347) {
        next = await __sfP347
      } else {
        __sfP347 = callRefreshApi(curSlot.refresh, curSlot.access).finally(() => { try { __v347RtInflight.delete(__rtK347) } catch {} })
        __v347RtInflight.set(__rtK347, __sfP347)
        try { next = await __sfP347 } catch (eRt) { throw eRt }
      }
      const nsub = __rSrJwtSubV38(next.access)
      if (uid && nsub && nsub !== uid) {
        const eM = new Error("renewed token sub does not match account uid; discarded without expiring sign-in")
        eM.status = 502
        throw eM
      }
      try { renewed.set(curSlot.refresh, { next, at: Date.now() }) } catch {}
      const p = await persistExactSlot(found0.key, curSlot, next)
      if (p && p.ok && p.adoptedRec) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        const aD = p.adoptedRec
        publishToken(found0.key, aD.access, Number(aD.expires) || expOfRec(aD), aD.refresh)
        return { ok: true, access: aD.access, expires: Number(aD.expires) || expOfRec(aD), slotKey: found0.key, signIn: "kept", saved: true, adopted: true }
      }
      publishToken(found0.key, next.access, next.expires || expOfRec(next), next.refresh || curSlot.refresh)
      if (!p.ok || !p.saved) {
        try {
          const savedBody = { ...curSlot, ...next, type: "oauth", refresh: next.refresh || curSlot.refresh, expires: next.expires || expOfRec(next) }
          unsaved.set(curSlot.refresh, savedBody)
          if (next.refresh) unsaved.set(next.refresh, savedBody)
        } catch {}
      }
      return { ok: true, access: next.access, expires: next.expires || 0, slotKey: found0.key, signIn: "renewed", saved: !!(p.ok && p.saved) }
    } finally {
      try { release() } catch {}
    }
  }
  const foundInit = findSlotIn(readAuthDisk())
  const sfKey = foundInit ? foundInit.key : ("uid:" + String(uid || entry.token || "").slice(-24))
  const sfMap = globalThis.__raccoonSlotRenewSFV345 || (globalThis.__raccoonSlotRenewSFV345 = new Map())
  let p = sfMap.get(sfKey)
  if (!p) {
    p = runLocked().finally(() => { try { if (sfMap.get(sfKey) === p) sfMap.delete(sfKey) } catch {} })
    sfMap.set(sfKey, p)
  }
  try {
    return await p
  } catch (e) {
    try {
      const f2 = findSlotIn(readAuthDisk())
      const acc2 = f2?.rec?.access || ""
      if (acc2 && acc2 !== entry.token) {
        const exp2 = expOfRec(f2.rec)
        const iat2 = __rSrJwtIatMsV3(acc2), iatE = __rSrJwtIatMsV3(entry.token || "")
        if ((!exp2 || exp2 > Date.now() + 30000) && (!iat2 || !iatE || iat2 >= iatE) && (!uid || !__rSrJwtSubV38(acc2) || __rSrJwtSubV38(acc2) === uid)) {
          publishToken(f2.key, acc2, exp2, f2.rec.refresh)
          return { ok: true, access: acc2, expires: exp2, slotKey: f2.key, signIn: "renewed", adopted: true }
        }
      }
    } catch {}
    return { ok: false, expired: e?.signIn === "expired", message: String(e?.message || e).slice(0, 160) }
  }
}
function __rSrJwtExpMsV34(tok) {
  try { const j = decodeJwtClaims(tok); return j?.exp ? Number(j.exp) * 1000 : 0 } catch { return 0 }
}

function __rSrFindRefreshForEntryV41(entry) {
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const raw = JSON.parse(readFileSync(cfgDir + "/plugin-auth.json", "utf8"))
    const ids = __rSrJwtIdsV40(entry.token)
    for (const v of Object.values(raw || {})) {
      if (!v || !v.access || !v.refresh) continue
      if (v.access === entry.token) return v.refresh === v.access ? "" : String(v.refresh)
      const vids = __rSrJwtIdsV40(v.access)
      if (ids.length && vids.some(x => ids.includes(x))) return v.refresh === v.access ? "" : String(v.refresh)
    }
  } catch {}
  return ""
}

// raccoon bounded retry + local trace v1 (local patch)
function __rV1Trace(o) {
  try {
    const p = process.env.MAGPIE_CONFIG_DIR ? (process.env.MAGPIE_CONFIG_DIR + "/router-trace.jsonl") : ((process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")) + "/raccoon-router-trace.jsonl")
    try { if (Number(__fsNsV39.statSync(p).size) > 3 * 1024 * 1024) __fsNsV39.writeFileSync(p, "", "utf8") } catch {}
    __fsNsV39.appendFileSync(p, JSON.stringify({ t: new Date().toISOString(), ...o }) + "\n", "utf8")
  } catch {}
}
async function __rV1CallUp(fn, label, model, step, t0) {
  try { const r = await fn(); __rV1Trace({ ev: "up", step, label, model, ms: Date.now() - t0, status: r.status, ok: r.ok }); return r }
  catch (e) { __rV1Trace({ ev: "up-err", step, label, model, ms: Date.now() - t0, err: String(e?.message || e).slice(0, 160) }); throw e }
}
async function __rSrChat(parsedBody, input, init, origFetch, getAuth, onAuthSave) { // raccoon antirisk v3.4 official parity root seal (local patch)
  const __c41 = __rSrCfgV41()
  let freshAccess = ""
  try { const __ga = typeof getAuth === "function" ? await getAuth() : null; if (__ga && __ga.access) freshAccess = __ga.access } catch {}
  const req = input instanceof Request ? input : null
  const callerSig = init?.signal || req?.signal || null
  const wantStream = parsedBody?.stream === true
  const rawModel = String(parsedBody?.model || "sn-kimi-k3-1-pro")
  const cleanModel = rawModel.includes("/") ? rawModel.split("/").pop() : rawModel
  const h0 = init?.headers instanceof Headers ? init.headers : new Headers(init?.headers || (req ? req.headers : undefined))
  const sessKey = __rSrSessionKey(h0, parsedBody)
  const __callerV2 = __rSrCallerInfoV2(h0, parsedBody)
  const __isBulkV2 = __callerV2.isBulk
  const __callKindV2 = __callerV2.callKind
  const __summaryOnlyV34 = Boolean(__callerV2.isSummary) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
  const __ambientUidLocalV347 = (() => { try { return __rSrJwtSubV38(freshAccess) || '' } catch { return '' } })() /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
  const __upOptsV2 = { isBulk: __isBulkV2, isSummary: __summaryOnlyV34, callKind: __callKindV2, summary: __summaryOnlyV34, headers: h0, ambientUid: __ambientUidLocalV347 } /* raccoon compaction rescue 1.0.6: isSummary key parity */
  const estTokens = __rSrEstTokensV41(parsedBody)
  const reqStart = Date.now()
  const __pLenV1 = JSON.stringify(parsedBody?.messages || []).length, __isProbeV1 = Number(parsedBody?.max_tokens) > 0 && Number(parsedBody?.max_tokens) <= 64 && __pLenV1 <= 600
  const budgetMs = __isProbeV1 ? 30000 : (__isBulkV2 ? Math.max(300000, Number(__c41.summaryBudgetMs) || 420000) : 300000)

  // Clone pool entries so per-request token updates never mutate shared 20s cache objects across accounts
  const pool = __rSrPool().map((e) => ({ ...e }))
  try { __rSrStampFirstSeenV2(pool) } catch {}
  __rSrSt.tokenOverrideV41 = __rSrSt.tokenOverrideV41 || {}
  try {
    if (freshAccess) {
      const __fs = __rSrJwtSubV38(freshAccess)
      if (__fs) for (const __e of pool) {
        if (__e && __rSrJwtSubV38(__e.token) === __fs && __rSrJwtIatMsV3(freshAccess) >= __rSrJwtIatMsV3(__e.token)) __e.token = freshAccess
      }
    }
    for (const e of pool) {
      const sub = __rSrUidOfV41(e)
      const ov = __rSrSt.tokenOverrideV41[sub]
      if (ov && ov.until > Date.now() && ov.access && __rSrJwtSubV38(ov.access) === sub && __rSrJwtIatMsV3(ov.access) >= __rSrJwtIatMsV3(e.token)) e.token = ov.access
    }
  } catch {}

  const jsonResp = (obj, status, extraHeaders = {}) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...extraHeaders } })
  try {
    const nowG = Date.now()
    __rSrSt.v3BulkCoolUntil = Number(__rSrSt.v3BulkCoolUntil || 0)
    __rSrSt.v3BulkRejects = Number(__rSrSt.v3BulkRejects || 0)
    if (__isBulkV2 && !__summaryOnlyV34 && nowG < __rSrSt.v3BulkCoolUntil) {
      return jsonResp({ error: { message: "raccoon bulk/summary guard cooling after repeated refusals; not sending to account", type: "raccoon_bulk_circuit_open", resets_at: Math.ceil(__rSrSt.v3BulkCoolUntil / 1000) } }, 429, { "Retry-After": String(Math.max(60, Math.ceil((__rSrSt.v3BulkCoolUntil - nowG) / 1000))) })
    }
    if (__isBulkV2 && !__summaryOnlyV34 && pool.length > 0) {
      const nowH = __rSrReadHealth()
      const warmHrsG = Number(__c41.newAccountWarmHours) || 24
      const nonWarm = pool.filter(e => e && !__rSrIsWarmAccountV3(e, nowH, nowG, warmHrsG))
      if (nonWarm.length === 0) {
        return jsonResp({ error: { message: "raccoon new-account warm guard: all available accounts are <" + warmHrsG + "h old; background summary/compact blocked to prevent risk-control ban", type: "raccoon_warm_summary_blocked" } }, 429, { "Retry-After": "1800" })
      }
    }
  } catch {}
  const remainMs = () => Math.max(0, budgetMs - (Date.now() - reqStart))

  // Build request-completion handler with SSE model rewrite + X-Magpie-Sign-In + exactly-once release.
  function __finishOkV34(entry, r, signInState) {
    let released = false
    let __relTimerV343 = null
    const relOnce = () => { if (!released) { released = true; try { if (__relTimerV343) clearTimeout(__relTimerV343); __relTimerV343 = null } catch {} try { if (__pingTimerV104) clearInterval(__pingTimerV104); __pingTimerV104 = null } catch {} try { __rSrRelease(entry) } catch {} } } // raccoon antirisk v3.4.3 pool & session isolation seal (local patch) safe idempotent release
    try { __rlUnparkRaccoon(entry) } catch {}
    try {
      const prevOk = (__rSrReadHealth().accounts?.[entry.key]?.totalOk) || 0
      __rSrNoteHealth(entry.key, { lastOkAt: Date.now(), lastErr: "", totalOk: prevOk + 1, coolUntil: 0 }, false)
    } catch {}
    try { if (__isBulkV2 && !__summaryOnlyV34) { __rSrSt.v3BulkRejects = 0; __rSrSt.v3BulkCoolUntil = 0 } } catch {}
    const __rewriteLine = (line) => {
      if (!line.startsWith("data:")) return line
      const dataStr = line.slice(5).trim()
      if (!dataStr || dataStr === "[DONE]") return line
      try {
        const obj = JSON.parse(dataStr)
        if (obj && typeof obj === "object" && "model" in obj && obj.model !== rawModel) {
          obj.model = rawModel
          return "data: " + JSON.stringify(obj)
        }
      } catch {}
      return line
    }
    if (!wantStream || !r.body) {
      return (async () => {
        let __bt = null
        try {
          const text = await Promise.race([r.text(), new Promise((_, rej) => { __bt = setTimeout(() => { try { r.body?.cancel("nonstream timeout").catch(() => {}) } catch {} rej(new Error("nonstream body timeout")) }, 300000) })]).finally(() => { if (__bt) clearTimeout(__bt) })
          relOnce()
          let outText = text /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
          if (!r[__v349PreParsedSym]) {
            try {
              const j = JSON.parse(text)
              if (j && typeof j === "object" && "model" in j && j.model) j.model = rawModel
              const pt = j?.usage?.prompt_tokens
              if (typeof pt === "number" && pt > 0) try { __rSrReconcileTokensV41(entry.key, estTokens, pt) } catch {}
              outText = JSON.stringify(j)
            } catch {}
          } else {
            try {
              const m0 = text.match(/"prompt_tokens"\s*:\s*(\d+)/)
              if (m0 && Number(m0[1]) > 0) __rSrReconcileTokensV41(entry.key, estTokens, Number(m0[1]))
            } catch {}
          }
          return new Response(outText, { status: r.status, headers: { "Content-Type": r.headers.get("content-type") || "application/json", "X-Magpie-Sign-In": signInState || "kept" } })
        } catch (e) {
          relOnce()
          return jsonResp({ error: { message: "upstream body read failed", type: "upstream_read_error" } }, 502, { "X-Magpie-Sign-In": signInState || "kept" })
        }
      })()
    }
    let __pingTimerV104 = null
    __relTimerV343 = setTimeout(() => { relOnce() }, 20 * 60e3); __relTimerV343.unref?.() // raccoon antirisk v3.4.3 pool & session isolation seal (local patch): hard release cap so abandoned streams never leak inFlight forever
    const reader = r.body.getReader()
    const dec = new TextDecoder()
    const enc = new TextEncoder()
    let __streamCtrlV104 = null
    __pingTimerV104 = setInterval(() => {
      try {
        if (!released && __streamCtrlV104) __streamCtrlV104.enqueue(enc.encode(": raccoon-keepalive\n\n"))
      } catch {}
    }, 15000)
    __pingTimerV104.unref?.()
    let buf = ""
    const stream = new ReadableStream({
      start(c) { __streamCtrlV104 = c },
      async pull(controller) {
        let timer = null
        try {
          const res = await Promise.race([
            reader.read(),
            new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("raccoon stream idle timeout")), (__isProbeV1 ? 60000 : 600000)) })
          ])
          if (timer) clearTimeout(timer)
          if (res.done) {
            if (buf) { try { controller.enqueue(enc.encode(__rewriteLine(buf))) } catch {} }
            relOnce(); try { controller.close() } catch {}
            return
          }
          buf += dec.decode(res.value, { stream: true })
          const lines = buf.split(/\r?\n/)
          buf = lines.pop() ?? ""
          if (lines.length) controller.enqueue(enc.encode(lines.map(__rewriteLine).join("\n") + "\n"))
          else if (buf.length < 65536) { /* keep partial line */ }
          else { controller.enqueue(enc.encode(buf)); buf = "" }
        } catch (e) {
          if (timer) clearTimeout(timer)
          relOnce()
          try { await reader.cancel(e) } catch {}
          try { controller.error(e) } catch {}
        }
      },
      cancel() { relOnce(); try { reader.cancel() } catch {} },
    })
    return new Response(stream, { status: r.status, headers: { "Content-Type": r.headers.get("content-type") || "text/event-stream; charset=utf-8", "X-Magpie-Sign-In": signInState || "kept" } })
  }

  const tried = new Set()
  let lastStatus = 503, lastBody = '{"error":{"message":"no healthy raccoon account","type":"raccoon_no_healthy_account"}}', lastRetryAfter = 60
  __rV1Trace({ ev: "enter", bulk: __isBulkV2, ck: __callKindV2, agent: __callerV2.agent, model: cleanModel, stream: wantStream, mt: parsedBody?.max_tokens })
  const maxFail = Math.min(6, Math.max(2, pool.length)) /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
  let __upAttemptsV343 = 0 // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
  __rSrSt.noCreditsUntilV34 = __rSrSt.noCreditsUntilV34 || {}

  outerLoopV343: for (let step = 0; step < maxFail; step++) { // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
    if (callerSig?.aborted) return jsonResp({ error: { message: "request canceled" } }, 499)
    const rem = remainMs()
    if (rem < 1500) break

    // Respect short memory cool for accounts that just reported insufficient credits (1000007)
    const nowPick = Date.now()
    for (const e of pool) {
      if (Number(__rSrSt.noCreditsUntilV34[e.key] || 0) > nowPick) tried.add(e.key)
    }

    const __tp = Date.now()
    const __pickWaitV347 = __summaryOnlyV34 ? Math.min(180000, Math.max(20000, rem - 500)) : (__isBulkV2 ? Math.min(60000, Math.max(3000, rem - 500)) : Math.min(15000, Math.max(500, rem - 500))) /* raccoon compaction rescue 1.0.6 */
    const entry = await __rSrPick(pool, sessKey, tried, cleanModel, estTokens, __pickWaitV347, __upOptsV2)
    __rV1Trace({ ev: "pick", step, ms: Date.now() - __tp, label: entry ? entry.label : null, model: cleanModel })
    if (!entry) { /* raccoon antirisk v3.4.4 final seal (local patch) */
      if (__isBulkV2) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        const __hB347 = __rSrReadHealth() || {}
        const __nowB347 = Date.now()
        const __anyAccNotCooled = pool.some((e) => { const ac = __hB347.accounts?.[e.key] || {}; return !(Number(ac.coolUntil || 0) > __nowB347 || Number(ac.bannedUntil || 0) > __nowB347) })
        if (__anyAccNotCooled) { if (__summaryOnlyV34) { /* summary must never be refused locally: fall through to fallback retry loop below */ } else { return jsonResp({ error: { message: "本地后台任务排队中，稍后自动重试", type: "rate_limit_error", code: "local_queue_wait" } }, 429, { "Retry-After": "20", "X-Magpie-Sign-In": "kept" }) } }
      }
      if (Number(__upAttemptsV343 || 0) === 0 && pool.length > 0) {
        try {
          const __hP = __rSrReadHealth() || {}
          const __nowP = Date.now()
          const __untried = pool.filter((e) => e && !tried.has(e.key))
          const __cand = __untried.length ? __untried : pool
          const __info = __cand.map((e) => {
            const __bare = String(cleanModel || "")
            const __alt = __bare.endsWith("-p") ? __bare.slice(0, -2) : __bare + "-p"
            const __mc = Math.max(Number(__hP.modelCool?.[e.key + "::" + __bare] || 0), Number(__hP.modelCool?.[e.key + "::" + __alt] || 0))
            const __ac = (__hP.accounts && __hP.accounts[e.key]) || {}
            const __accCool = Number(__ac.coolUntil || 0) > __nowP || Number(__ac.bannedUntil || 0) > __nowP
            const __creditCool = Number(__rSrSt.noCreditsUntilV34?.[e.key] || 0) > __nowP
            const __modCool = __mc > __nowP && !__accCool
            return { modOnly: __modCool && !__creditCool, creditOnly: __creditCool && !__accCool, accCool: __accCool, until: Math.max(__mc, Number(__ac.coolUntil || 0)) }
          })
          if (__info.every((x) => x.modOnly)) {
            lastStatus = 403 /* raccoon antirisk v3.4.5 round2 seal (local patch) */
            lastRetryAfter = 60
            lastBody = JSON.stringify({ error: { message: "model permission refused (200114) cooling for model " + rawModel, type: "raccoon_model_permission", model: rawModel, code: 200114 } })
          } else if (__info.every((x) => x.creditOnly || x.modOnly) && __info.some((x) => x.creditOnly)) {
            lastStatus = 400
            lastRetryAfter = 60
            lastBody = JSON.stringify({ error: { message: "Raccoon 积分余额不足（1000007），池内账号均在积分冷却中", type: "insufficient_quota", code: 1000007 } })
          } else if (__info.some((x) => x.accCool)) {
            const __fut = __info.map((x) => x.until).filter((t) => t > __nowP)
            const __nextAt = __fut.length ? Math.min(...__fut) : (__nowP + 300e3)
            const __ra = Math.max(30, Math.ceil((__nextAt - __nowP) / 1000))
            lastStatus = 429
            lastRetryAfter = __ra
            lastBody = JSON.stringify({ error: { message: "raccoon pool accounts rate/risk cooled (kept sign-in)", type: "rate_limit_error", resets_at: Math.ceil((__nowP + __ra * 1000) / 1000) } })
          }
        } catch {}
      }
      break
    }
    tried.add(entry.key)
    __rSrRecordTokensV41(entry.key, estTokens, null)

    // Model catalog guard for THIS account: if we KNOW this account's catalog and it does not serve the model,
    // never send it to upstream (vendor silently bills fallback model raccoon-090dd3-p on unknown models!).
    let heldInFlight = true /* raccoon antirisk v3.4.5 round2 seal (local patch): declared before catalog guard so no TDZ & no double release */
    try {
      const ownModels = __rSrOwnCatalogModelsV34(entry)
      if (ownModels && ownModels.length && typeof modelFor === "function" && modelFor(cleanModel, ownModels) === null) {
        try { __rSrRelease(entry) } catch {} heldInFlight = false
        try { tried.add(entry.key) } catch {}
        lastStatus = 404; lastRetryAfter = 5; lastBody = JSON.stringify({ error: { message: "model_not_found on this account catalog", type: "model_not_found", code: "model_not_found" } }) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
        if (step < maxFail - 1) continue
        return unservedAnswer(rawModel, "kept")
      }
    } catch {}

    // Per-request token rotation state for the inner unified classification pipeline.
    // pick() acquired 1 inFlight slot for entry; tokenAttemptToTry starts as entry.token.
    let tokenToTry = entry.token
    let retriedHostFresh = false
    let retriedOfficialRenew = false
    let retriedIamConfirm = false /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    let retriedMaxCompFallback = false
    let signInState = "kept"
    let didRenewOk = false
    let outerAction = "next" // 'return' when result already assigned below

    // Inner loop runs the SAME error classifier for initial request AND every retry (fresh token / renewed / max_completion fallback).
    try { // raccoon 1.0.4 guaranteed inFlight release on all inner-loop exits
    while (true) {
      if (callerSig?.aborted) { if (heldInFlight) { __rSrRelease(entry); heldInFlight = false } return jsonResp({ error: { message: "request canceled" } }, 499) }
      const remIn = remainMs()
      if (remIn < 1200) break
      if (!heldInFlight) { __rSrAcquire(entry); heldInFlight = true }

      const curEntry = tokenToTry === entry.token ? entry : { ...entry, token: tokenToTry }
      // Keep account token fresh in in-memory pool cache if renewed (only if newer iat)
      if (tokenToTry !== entry.token) {
        try {
          const shared = __rSrPool().find((x) => x && x.key === entry.key)
          if (shared && __rSrJwtIatMsV3(tokenToTry) >= __rSrJwtIatMsV3(shared.token)) shared.token = tokenToTry
        } catch {}
      }

      let r = null
      try {
        __upAttemptsV343 = Number(__upAttemptsV343 || 0) + 1
        if (__upAttemptsV343 > 10) { __rSrRelease(entry); heldInFlight = false; lastStatus = 503; lastRetryAfter = 10; lastBody = JSON.stringify({ error: { message: "upstream retry budget reached (10 attempts)", type: "upstream_retry_budget" } }); break outerLoopV343 } /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */ // raccoon antirisk v3.4.3 pool & session isolation seal (local patch): hard cap <=4 upstream POSTs per user prompt
        __rSrNoteBulkStartV2(entry.key, estTokens, __isBulkV2)
        const __coAtt347 = { ...__upOptsV2, forceMaxCompletion: retriedMaxCompFallback } /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */; r = await __rV1CallUp(() => __rSrUpstream(curEntry, cleanModel, parsedBody, sessKey, callerSig, Math.min(__isProbeV1 ? 25000 : 150000, Math.max(5000, remIn)), __coAtt347), entry.label, cleanModel, step, Date.now())
      } catch (e) {
        __rSrRelease(entry); heldInFlight = false
        const msg = String(e?.message || e?.cause?.message || e || "")
        if (callerSig?.aborted || e?.name === "AbortError" && callerSig?.aborted) return jsonResp({ error: { message: "request canceled" } }, 499)
        if (__rSrIsLocalProxyErrV41(e, entry)) {
          try { __rSrKickPoolHealV41() } catch {}
          __rSrNoteHealth(entry.key, { lastErr: "local_proxy_refused (pool down, account NOT penalized)" }, true)
          return jsonResp({ error: { message: "本地代理端口暂不可用（正在自动重启代理池，账号未受罚、未计冷却）", type: "local_proxy_unavailable" } }, 502, { "Retry-After": "5" })
        }
        const isTimeout = e?.__nonStreamTimeoutV349 || /TTFB timeout|timed out|TimeoutError/i.test(msg) || e?.name === "TimeoutError" /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
        // Never blindly replay a full prompt on network/timeout failure: upstream may have already billed it.
        __rSrNoteHealth(entry.key, { lastErr: (isTimeout ? "upstream TTFB timeout (not replayed)" : ("upstream net err (not replayed): " + msg)).slice(0, 120) }, true)
        const st = isTimeout ? 504 : 503
        return jsonResp({ error: { message: isTimeout ? "upstream response timeout (not retried internally to prevent duplicate billing)" : ("upstream network error (not retried internally to prevent duplicate billing): " + msg.slice(0, 100)), type: isTimeout ? "upstream_ttfb_timeout" : "upstream_network_error" } }, st, { "Retry-After": "10" })
      }

      if (r.ok) {
        const __ambOkV344 = (() => { const au = String(__upOptsV2?.ambientUid || ""); if (!au) return true; const eu = String(__rSrUidOfV41(entry) || ""); return !eu || eu === au })() /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        const stOk = didRenewOk && r.ok && __ambOkV344 ? "renewed" : (!__ambOkV344 && signInState === "renewed" ? "kept" : (signInState || "kept")) /* raccoon antirisk v3.4.4 final seal (local patch) */
        // __finishOkV34 releases held slot once (after body consumption or stream end)
        return __finishOkV34(entry, r, stOk)
      }

      const errText = await r.text().catch(() => "")
      try { __rSrRelease(entry); heldInFlight = false } catch {}
      __rV1Trace({ ev: "up-body", step, label: entry.label, model: cleanModel, status: r.status, code: __rSrParseCodeV41(errText).code, body: errText.slice(0, 220) })
      const { code, json: errJson } = __rSrParseCodeV41(errText)
      const textLow = errText.toLowerCase()
      const now = Date.now()
      const prev = __rSrReadHealth().accounts?.[entry.key] || {}

      // 200009 disabled -> permanent removal + non-retryable 403
      if (code === "200009" || code === "user_disabled" || /\[200009\]/.test(errText)) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
        try { __rSrDisableAccountForeverV33(entry, "200009 user_disabled") } catch {}
        __rSrNoteHealth(entry.key, { bannedUntil: now + 365 * 86400e3, coolUntil: now + 365 * 86400e3, lastErr: "200009 user_disabled (permanently removed from pool)", totalFail: (prev.totalFail || 0) + 1 }, true)
        return new Response(JSON.stringify({ error: { message: "raccoon account disabled by upstream (200009 user_disabled); permanently removed from pool", type: "account_disabled", code: 200009 } }), { status: 403, headers: { "Content-Type": "application/json" } })
      }

      // 100041 content safety -> never switch account on flagged content
      if (code === "100041" || /\[100041\]/.test(errText)) {
        __rSrNoteHealth(entry.key, { lastErr: "100041 content safety filter (no account switch, no retry)", totalFail: (prev.totalFail || 0) + 1 }, false)
        return new Response(JSON.stringify({ error: { message: "raccoon content safety filter refused (100041); not retried on other accounts to protect pool", type: "content_filter", code: 100041 } }), { status: 400, headers: { "Content-Type": "application/json" } })
      }

      // 200109 / 200103 risk control -> park account until reset, return 429 immediately (NO account switching on risk control)
      const is109 = code === "200109" || /\[200109\]/.test(errText)
      const is103 = code === "200103" || /\[200103\]/.test(errText)
      if (is109 || is103) {
        const codeNum = is109 ? 200109 : 200103
        const repeat = prev.last109At && (now - prev.last109At < 7 * 86400e3)
        let coolMs = (repeat ? __c41.cool109RepeatHours : __c41.cool109Hours) * 3600e3
        const raSec = Number(r.headers.get("retry-after") || 0)
        if (raSec * 1000 > coolMs) coolMs = raSec * 1000
        const vendorResets = Number(errJson?.error?.resets_at || errJson?.resets_at || 0)
        const until = Math.max(now + coolMs, vendorResets > now / 1000 ? vendorResets * 1000 : 0)
        const slowUntil = until + (__c41.slowStartHours * 3600e3)
        __rSrNoteHealth(entry.key, { coolUntil: until, last109At: now, slowStartUntil: slowUntil, lastErr: codeNum + " risk control", totalFail: (prev.totalFail || 0) + 1 }, true)
        __rSrWriteRootV41(hh => { hh.cascadeUntil = Math.max(Number(hh.cascadeUntil) || 0, now + 2 * 3600e3) })
        try { __rlParkRaccoon(entry, until, codeNum, codeNum + " restriction (parked until reset)") } catch {}
        try { if (__isBulkV2 && !__summaryOnlyV34) { __rSrSt.v3BulkRejects = Number(__rSrSt.v3BulkRejects || 0) + 1; if (__rSrSt.v3BulkRejects >= 2) __rSrSt.v3BulkCoolUntil = Date.now() + 10 * 60e3 } } catch {}
        const resetsAt = Math.ceil(until / 1000)
        const raSecOut = Math.max(60, resetsAt - Math.floor(now / 1000))
        const b = JSON.stringify({ error: { message: String(errJson?.error?.message || ("商汤小浣熊风控限制 [" + codeNum + "]，已自动暂停保护账号")).slice(0, 240), type: "raccoon_restricted", code: codeNum, resets_at: resetsAt } })
        return __rSrLimited429V2(b, raSecOut)
      }

      // 200114 model permission refused -> model-only cool, HTTP 403 (never fake 429, never whole-account ban)
      if (code === "200114" || /\[200114\]/.test(errText) || errText.includes("当前请求无权访问模型服务")) {
        const until = now + (Number(__c41.modelCoolMin) > 0 ? Number(__c41.modelCoolMin) : 25) * 60e3
        __rSrNoteHealth(entry.key, { lastErr: "200114 model-only cool (" + cleanModel + ")", totalFail: (prev.totalFail || 0) + 1 }, true)
        __rSrWriteRootV41(hh => {
          hh.modelCool = hh.modelCool || {}
          hh.modelCool[entry.key + "::" + cleanModel] = Math.max(Number(hh.modelCool[entry.key + "::" + cleanModel]) || 0, until)
          const __altMk = entry.key + "::" + (cleanModel.endsWith("-p") ? cleanModel.slice(0, -2) : cleanModel + "-p"); hh.modelCool[__altMk] = Math.max(Number(hh.modelCool[__altMk]) || 0, until) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
          const hk = (hh.accounts && hh.accounts[entry.key]) || null
          if (hk && String(hk.lastErr || "").startsWith("200114")) { hk.bannedUntil = 0; hk.coolUntil = 0 }
        })
        const b = JSON.stringify({ error: { message: "model permission refused (200114) for " + cleanModel, type: "raccoon_model_permission", model: cleanModel, code: 200114, resets_at: Math.ceil(until / 1000) } })
        return new Response(b, { status: 403, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept", "Retry-After": String(Math.ceil((until - now) / 1000)) } }) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
      }

      // 401 auth -> unified pipeline retries (never bare-return sub-response!)
      if (r.status === 401) {
        // A) Host fresh access token: ONLY if same JWT sub as this entry!
        if (freshAccess && freshAccess !== tokenToTry && !retriedHostFresh && __rSrJwtSubV38(freshAccess) && __rSrJwtSubV38(freshAccess) === __rSrJwtSubV38(entry.token) && __rSrJwtIatMsV3(freshAccess) >= __rSrJwtIatMsV3(tokenToTry)) {
          retriedHostFresh = true
          tokenToTry = freshAccess
          continue
        }
        // B) Official renewal for THIS slot only (renewToken single-flight + exact slot save, never raw.raccoon overwrite)
        if (!retriedOfficialRenew && entry.kind !== "desktop") {
          retriedOfficialRenew = true
          let rn = null
          try { rn = await __rSrOfficialRenewForEntryV34(entry) } catch (eR) { rn = { ok: false, expired: eR?.signIn === "expired", message: String(eR?.message || eR) } }
          if (rn && rn.ok && rn.access && rn.access !== tokenToTry) {
            tokenToTry = rn.access
            didRenewOk = true
            signInState = "renewed"
            if (uidOfEntry(__rSrUidOfV41(entry))) {
              try { __rSrSt.tokenOverrideV41[__rSrUidOfV41(entry)] = { access: rn.access, until: Date.now() + 55 * 60e3 } } catch {}
            }
            continue
          }
          // Official parity: if refresh produced no newer token for a refused 401, final signInState is 'expired';
          // ONLY when refresh itself failed transiently (non-expired network/5xx error) AND we have no retry left is signIn 'kept'.
          const isExpired = rn && rn.ok ? true : !!(rn && rn.expired)
          // Keep short cool only for transient failure? NO: never convert 401 into pool-cooling 503.
          // Record diagnostic without coolUntil so picker state stays honest for host.
          __rSrNoteHealth(entry.key, { lastErr: isExpired ? "401 refresh rejected (expired sign-in)" : ("401 renewal transient failure: " + String(rn?.message || "").slice(0, 80)), totalFail: (prev.totalFail || 0) + 1 }, true)
          const __embUidV343 = String(__upOptsV2?.ambientUid || "") /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
          const __entryUidV343 = __rSrUidOfV41(entry) || ""
          const __isAmbientEntryV343 = !__embUidV343 || !__entryUidV343 || __embUidV343 === __entryUidV343
          const __sigHdrV343 = (__isAmbientEntryV343 && isExpired) ? "expired" : "kept" /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
          if (!__isAmbientEntryV343) {
            if (isExpired) {
              try { __rSrNoteHealth(entry.key, { coolUntil: Date.now() + 30 * 60e3, lastErr: "sub-account refresh expired (30m pool cool; sign-in untouched)", totalFail: (prev.totalFail || 0) + 1 }, true) } catch {}
            }
            tried.add(entry.key)
            const __hasNextAcc = step < maxFail - 1 && pool.some((e2) => e2 && e2.key !== entry.key && !tried.has(e2.key))
            lastStatus = 401; lastRetryAfter = 5; lastBody = JSON.stringify({ error: { message: "pool sub-account token refused (kept sign-in)", type: "authentication_error" } })
            if (__hasNextAcc) {
              try { if (heldInFlight) { __rSrRelease(entry); heldInFlight = false } } catch {}
              continue outerLoopV343
            }
            if (heldInFlight) { try { __rSrRelease(entry); heldInFlight = false } catch {} }
            break
          }
          if (isExpired) {
            // Never tell host ambient slot is expired if disk already holds a newer valid token for this account (concurrent renewal saved it)
            try {
              const __dskV = __v347FindFreshOnDisk("", __embUidV343, tokenToTry)
              if (__dskV && __dskV.access && __dskV.access !== tokenToTry) {
                __rSrSt.tokenOverrideV41 = __rSrSt.tokenOverrideV41 || {}
                const __dsSub = __rSrJwtSubV38(__dskV.access) || __embUidV343
                __rSrSt.tokenOverrideV41[__dsSub] = { access: __dskV.access, until: (Number(__dskV.expires || 0) || Date.now() + 55 * 60e3) - 300000 }
                if (heldInFlight) { try { __rSrRelease(entry); heldInFlight = false } catch {} }
                return jsonResp({ error: { message: "concurrent renewal found fresh token; retry to use it", type: "raccoon_renew_raced" } }, 409, { "Retry-After": "1", "X-Magpie-Sign-In": "kept" })
              }
            } catch {}
          }
          return new Response(JSON.stringify({ error: { message: isExpired ? "raccoon sign-in expired and refresh token refused by server; please sign in again" : "raccoon access token expired; renewal temporarily failed, try again shortly", type: "authentication_error", code: 401 } }), {
            status: 401,
            headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": __sigHdrV343, "Retry-After": isExpired ? "300" : "15" },
          })
        }
        __rSrNoteHealth(entry.key, { lastErr: "401 persisted/refreshed token still refused by upstream", totalFail: (prev.totalFail || 0) + 1 }, true)
        const __sigHdr2V343 = "kept" /* raccoon antirisk v3.4.4 final seal (local patch) */ // same-token upstream 401 never marks host sign-in expired
        return new Response(JSON.stringify({ error: { message: "raccoon access token refused by upstream (401)", type: "authentication_error", code: 401 } }), { status: 401, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": __sigHdr2V343 } })
      }

      // Insufficient credits (1000007) can arrive on HTTP 400 or 429; never label as rate-limit 429 (causes host rate-park) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
      if (code === "1000007" || /\[1000007\]/.test(errText) || textLow.includes("积分余额不足")) {
        try {
          const cr = await creditsAnswer(new Response(errText, { status: 400, headers: { "Content-Type": "application/json" } }), "kept", entry.token)
          __rSrSt.noCreditsUntilV34[entry.key] = Date.now() + 30 * 60e3
          __rSrNoteHealth(entry.key, { lastErr: "1000007 insufficient credits (30m local cool)", totalFail: (prev.totalFail || 0) + 1 }, false)
          if (cr) return cr
        } catch {}
        return new Response(JSON.stringify({ error: { message: "Raccoon 积分余额不足（1000007），请充值或更换账号", type: "insufficient_quota", code: 1000007 } }), { status: 400, headers: { "Content-Type": "application/json", "X-Magpie-Sign-In": "kept" } })
      }

      // 429 family
      if (r.status === 429 || textLow.includes("user_model_rate_limited")) {
        const raSec = Number(r.headers.get("retry-after") || 0)
        if (code === "200108" || /\[200108\]/.test(errText)) {
          const until = now + Math.max(60 * 60e3, raSec * 1000)
          __rSrNoteHealth(entry.key, { coolUntil: until, lastErr: "200108 frequency", totalFail: (prev.totalFail || 0) + 1 }, true)
          try { __rlParkRaccoon(entry, until, 200108, "200108 frequency limit (parked until reset)") } catch {}
          try { if (__isBulkV2 && !__summaryOnlyV34) { __rSrSt.v3BulkRejects = Number(__rSrSt.v3BulkRejects || 0) + 1; if (__rSrSt.v3BulkRejects >= 2) __rSrSt.v3BulkCoolUntil = Date.now() + 5 * 60e3 } } catch {}
          const resetsAt = Math.ceil(until / 1000)
          const raOut = Math.max(60, resetsAt - Math.floor(Date.now() / 1000))
          lastStatus = 429; lastRetryAfter = raOut
          lastBody = JSON.stringify({ error: { message: "frequency code 200108", type: "rate_limit_error", code: 200108, resets_at: resetsAt } })
        } else {
          const until = raSec > 0 ? Math.min(now + 30 * 60e3, now + raSec * 1000) : now + 20e3
          __rSrNoteHealth(entry.key, { coolUntil: Math.max(Number(prev.coolUntil) || 0, until), lastErr: "HTTP 429 rate limit: account parked until window reset" }, true)
          try { __rlParkRaccoon(entry, until, 429, "HTTP 429 rate limit (auto-parked until reset)") } catch {}
          const resetsAt = Math.ceil(until / 1000)
          const raOut = Math.max(5, resetsAt - Math.floor(Date.now() / 1000))
          try { if (__isBulkV2 && !__summaryOnlyV34) { __rSrSt.v3BulkRejects = Number(__rSrSt.v3BulkRejects || 0) + 1; if (__rSrSt.v3BulkRejects >= 2) __rSrSt.v3BulkCoolUntil = Date.now() + 5 * 60e3 } } catch {}
          // Only failover to another account if pool actually has an untried account; otherwise return consistent 429.
          const hasUntried = String(r.headers.get("x-should-retry") || "").toLowerCase() !== "false" && pool.some((e2) => e2 && e2.key !== entry.key && !tried.has(e2.key)) /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
          const b = JSON.stringify({ error: { message: String(errJson?.error?.message || errText || "upstream rate limit HTTP 429").slice(0, 240), type: "rate_limit_error", code: code || 429, resets_at: resetsAt } })
          if (hasUntried && step + 1 < maxFail && remainMs() > 3000) {
            lastStatus = 429; lastRetryAfter = raOut; lastBody = b
            try { tried.add(entry.key) } catch {} /* raccoon antirisk v3.4.8.1 nonstream-30s-and-429-failover (local patch) */
            break // exit inner loop -> outer for loop tries next healthy account
          }
          return new Response(b, { status: 429, headers: { "Content-Type": "application/json", "Retry-After": String(raOut) } })
        }
        const hasUntried2 = pool.some((e2) => e2 && e2.key !== entry.key && !tried.has(e2.key))
        if (hasUntried2 && step + 1 < maxFail && remainMs() > 3000) break
        return new Response(lastBody, { status: lastStatus, headers: { "Content-Type": "application/json", "Retry-After": String(lastRetryAfter), "X-Magpie-Sign-In": "kept" } })
      }

      // 5xx server error -> do not replay across accounts blindly (upstream may be overloaded); return clean 502
      if (r.status >= 500) {
        __rSrNoteHealth(entry.key, { lastErr: "HTTP " + r.status + " (no internal replay)", totalFail: (prev.totalFail || 0) + 1 }, true)
        return jsonResp({ error: { message: "upstream server error HTTP " + r.status + " (not retried internally to protect account)", type: "upstream_error" } }, 502, { "Retry-After": "8" })
      }

      // Official IAM 200901 session confirm: call iam/confirm once per entry token then replay same request /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
      if (code === "200901" && !retriedIamConfirm && __v347IsIamToken(tokenToTry)) {
        retriedIamConfirm = true
        try {
          const __okIam = await __v347EnsureIamConfirm(tokenToTry, entry.proxy && !__raccoonAllDirectV5() ? entry.proxy : "")
          if (__okIam) continue
        } catch {}
      }

      // Symmetric token-limit fallback: handles both max_tokens rejected (switch to mct) and mct rejected (switch to max_tokens) // raccoon antirisk v3.4.3 pool & session isolation seal (local patch)
      if (r.status === 400 && !retriedMaxCompFallback) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        const __errLow343 = String(errText || "").toLowerCase()
        const __p400J = (() => { try { return JSON.parse(errText) } catch { return null } })()
        const __ep400 = String(__p400J?.error?.param ?? __p400J?.param ?? "")
        const __ecode400 = String(__p400J?.error?.code ?? __p400J?.code ?? "")
        if (__errLow343.includes("unsupported") && (__errLow343.includes("max_completion_tokens") || __errLow343.includes("max_tokens")) && (__ecode400 === "unsupported_parameter" || !__ecode400) && (!__ep400 || __ep400 === "max_tokens" || __ep400 === "max_completion_tokens")) {
          if (typeof __coAtt347 !== "undefined" && __coAtt347.__sentMct) {
            retriedMaxCompFallback = "tokens"
            try { __rSrMaxCompBindV34.delete(String(cleanModel).toLowerCase()) } catch {}
          } else {
            retriedMaxCompFallback = "mct"
            try { __rSrMaxCompBindV34.add(String(cleanModel).toLowerCase()) } catch {}
          }
          continue
        }
      }

      if (r.status === 403) {
        const __bodyTrim = String(errText || "").trim()
        const __looksWaf = !__bodyTrim.startsWith("{") || /cloudflare|access denied|cdn-cgi|attention required|edge proxy|security policy/i.test(__bodyTrim)
        if (__looksWaf) {
          try { const __pt = entry.proxy ? __rSrPxExtractPortV40(entry.proxy) : ""; if (__pt) __rSrWriteRootV41(hh => { hh.proxyBad = hh.proxyBad || {}; hh.proxyBad[__pt] = now + 180000 }) } catch {}
          __rSrNoteHealth(entry.key, { lastErr: "WAF 403 edge block (returned as WAF, no blind retry)", totalFail: (prev.totalFail || 0) + 1 }, true)
          return jsonResp({ error: { message: "当前线路被边缘防护临时拦截 (WAF 403)，请稍后重试", type: "raccoon_waf_403", resets_at: Math.ceil((now + 45000) / 1000) } }, 502, { "Retry-After": "30" })
        }
        __rSrNoteHealth(entry.key, { lastErr: "HTTP 403 refused (returned as-is, no fake 429)", totalFail: (prev.totalFail || 0) + 1 }, true)
        return new Response(errText || JSON.stringify({ error: { message: "HTTP 403 refused", code: 403 } }), { status: 403, headers: { "Content-Type": r.headers.get("content-type") || "application/json" } })
      }

      // 400 insufficient credits (1000007) -> official creditsAnswer format + local no-credits cool
      if (r.status === 400) {
        try {
          const cr = await creditsAnswer(new Response(errText, { status: 400, headers: { "Content-Type": r.headers.get("content-type") || "application/json" } }), "kept", entry.token)
          if (cr) {
            __rSrSt.noCreditsUntilV34[entry.key] = Date.now() + 30 * 60e3
            __rSrNoteHealth(entry.key, { lastErr: "1000007 insufficient credits (30m local cool)" }, false)
            return cr
          }
        } catch {}
      }

      // Other errors: pass through with official X-Magpie-Sign-In state (and restrictedAnswer guard if vendor codes slipped in)
      try {
        const rWrap = new Response(errText, { status: r.status, headers: { "Content-Type": r.headers.get("content-type") || "application/json" } })
        const rs = await restrictedAnswer(rWrap, "kept", entry.token)
        if (rs) return rs
      } catch {}
      return new Response(errText || JSON.stringify({ error: { message: "HTTP " + r.status } }), { status: r.status, headers: { "Content-Type": r.headers.get("content-type") || "application/json" } })
    }
    }
    finally {
      if (heldInFlight) { try { __rSrRelease(entry) } catch {} heldInFlight = false }
    }
  }

  // raccoon antirisk v3.4.3 pool & session isolation seal (local patch): if every untried account was skipped solely by this model's 200114 cooldown (modelCool), tell host it's model-specific (403) rather than cooling whole account (503)
  try {
    if (lastStatus === 503 && pool.length > 0 && String(lastBody).includes("no healthy raccoon account")) {
      const __hAll = __rSrReadHealth()
      const __nowCk = Date.now()
      const __allModelCooled = pool.every((e) => {
        const __mc = Math.max(Number(__hAll.modelCool?.[e.key + "::" + cleanModel] || 0), Number(__hAll.modelCool?.[e.key + "::" + (cleanModel.endsWith("-p") ? cleanModel.slice(0, -2) : cleanModel + "-p")] || 0))
        const __aCool = Number(__hAll.accounts?.[e.key]?.coolUntil || 0) > __nowCk || Number(__hAll.accounts?.[e.key]?.bannedUntil || 0) > __nowCk
        return __mc > __nowCk && !__aCool
      })
      if (__allModelCooled) {
        lastStatus = 403 /* raccoon antirisk v3.4.5 round2 seal (local patch) */
        lastRetryAfter = 60
        lastBody = JSON.stringify({ error: { message: "model permission refused (200114) cooling for model " + rawModel, type: "raccoon_model_permission", model: rawModel, code: 200114 } })
      }
    }
  } catch {}
  if (lastStatus === 503 && String(lastBody).includes("raccoon_no_healthy_account") && pool.length > 0) {
    lastStatus = 503; lastRetryAfter = 20
    lastBody = JSON.stringify({ error: { message: "raccoon 账号正在冷却恢复中（非限流，请稍后重试）", type: "raccoon_pool_cooling", code: 503 } })
  }
  return new Response(lastBody, { status: lastStatus, headers: { "Content-Type": "application/json", "Retry-After": String(lastRetryAfter), "X-Magpie-Sign-In": "kept" } })
}
function uidOfEntry(u) { return String(u || "") }

// ---- raccoon antirisk v3.3 final root seal helpers (local patch) ----
function __rSrDisableAccountForeverV33(entry, reason) {
  try {
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const fp = cfgDir + "/raccoon-disabled-accounts.json"
    let j = {}
    try { const old = JSON.parse(readFileSync(fp, "utf8")); if (old && typeof old === "object" && !Array.isArray(old)) j = old } catch {}
    let uid = ""
    try { uid = String(__rSrJwtSubV38(entry.token) || "") } catch {}
    if (!uid && String(entry.key || "").startsWith("pool:") && String(entry.key).slice(5).length > 20) {
      try {
        const raw = JSON.parse(readFileSync(cfgDir + "/plugin-auth.json", "utf8"))
        for (const v of Object.values(raw || {})) {
          if (v && v.uid && String("pool:" + String(v.uid).slice(0, 24)) === String(entry.key)) { uid = String(v.uid); break }
        }
      } catch {}
    }
    if (uid) j[uid] = { disabled: true, reason: String(reason || "user_disabled").slice(0, 80), at: Date.now() }
    const tmp = fp + "." + process.pid + ".tmp"
    writeFileSync(tmp, JSON.stringify(j, null, 2), "utf8")
    try { renameSync(tmp, fp) } catch { writeFileSync(fp, JSON.stringify(j, null, 2), "utf8") }
    // bust 20s pool cache so disabled account is excluded on the very next pick
    __rSrSt.cachePoolAt = 0
  } catch {}
}
async function __rSrPersistRefreshedAuthV33(entry, nt, oldRefreshToken, getAuth, onAuthSave) { /* raccoon antirisk v3.4.4 final seal (local patch) */
  const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
  const fp = cfgDir + "/plugin-auth.json"
  try {
    const raw = JSON.parse(readFileSync(fp, "utf8"))
    const myUid = (() => { try { return String(__rSrJwtSubV38(nt.access) || "") } catch { return "" } })()
    const slotUid = (v) => { try { return String(v?.uid || (v?.access ? decodeJwtClaims(v.access)?.sub : "") || "") } catch { return String(v?.uid || "") } }
    const targetKeys = []
    if (entry && entry.slotKey && raw[entry.slotKey] && typeof raw[entry.slotKey] === "object") {
      const sv = raw[entry.slotKey]
      const su = slotUid(sv)
      const okMatch = (myUid && su && myUid === su) || sv.access === entry.token || (oldRefreshToken && sv.refresh === oldRefreshToken)
      const noClash = !myUid || !su || myUid === su
      if (okMatch && noClash) targetKeys.push(entry.slotKey)
    }
    if (targetKeys.length === 0) {
      for (const [k, v] of Object.entries(raw || {})) {
        if (!v || typeof v !== "object" || !v.access) continue
        const su = slotUid(v)
        if (myUid && su && myUid !== su) continue
        if (v.access === entry?.token || (oldRefreshToken && v.refresh === oldRefreshToken) || (myUid && su === myUid)) targetKeys.push(k)
      }
    }
    let changed = false
    for (const k of targetKeys) {
      const v = raw[k]
      if (v.access !== nt.access || (nt.refresh && v.refresh !== nt.refresh)) {
        raw[k] = { ...v, type: v.type || "oauth", access: nt.access, refresh: nt.refresh || v.refresh, expires: Number(nt.expires) || v.expires, ...(myUid && !v.uid ? { uid: myUid } : {}) }
        changed = true
      }
    }
    if (changed) { /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
      await __v347UpdateAuthSlots(fp, (curD) => {
        for (const k of targetKeys) {
          if (curD[k] && typeof curD[k] === "object" && raw[k]) {
            curD[k] = { ...curD[k], access: raw[k].access, refresh: raw[k].refresh, expires: raw[k].expires }
          }
        }
        return curD
      })
    }
  } catch {}
  try {
    const sub = __rSrJwtSubV38(nt.access) || __rSrUidOfV41(entry)
    __rSrSt.tokenOverrideV41 = __rSrSt.tokenOverrideV41 || {}
    __rSrSt.tokenOverrideV41[sub] = { access: nt.access, until: (Number(nt.expires) || (Date.now() + 55 * 60e3)) - 5 * 60e3 }
    if (Array.isArray(__rSrSt.cachePool)) {
      for (const e of __rSrSt.cachePool) {
        if (e && (e.key === entry.key || e.token === entry.token)) e.token = nt.access
      }
    }
  } catch {}
}
function __rSrRefreshSingleFlightV33(rt, entry, getAuth, onAuthSave) {
  const key = String(rt).slice(-32)
  __rSrSt.refreshLocksV33 = __rSrSt.refreshLocksV33 || {}
  if (__rSrSt.refreshLocksV33[key]) return __rSrSt.refreshLocksV33[key]
  const p = (async () => {
    const nt = await callRefreshApi(rt)
    if (nt?.access) {
      await __rSrPersistRefreshedAuthV33(entry, nt, rt, getAuth, onAuthSave)
      return nt
    }
    return null
  })().finally(() => { try { delete __rSrSt.refreshLocksV33[key] } catch {} })
  __rSrSt.refreshLocksV33[key] = p
  return p
}

function __rSrWrapFetch(origFetch, getAuth, onAuthSave) {
  return async function fetch(input, init = {}) {
    const req = input instanceof Request ? input : null
    let bodyText = init?.body
    if (bodyText === undefined && req) bodyText = await req.clone().text()
    let parsed = null
    try { parsed = typeof bodyText === "string" ? JSON.parse(bodyText) : null } catch {}
    const url = req ? req.url : String(input)
    let isChat = false
    try { isChat = new URL(url, "http://localhost").pathname.endsWith("/chat/completions") } catch {}
    if (!isChat || !parsed) return origFetch(input, init)
          /* ambientUid is per-request local in poolChat v3.4.7; no global singleton */ /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    return __rSrChat(parsed, input, init, origFetch, getAuth, onAuthSave) // raccoon audit hardening v38 (local patch)
  }
}

let __raccoonPluginClientV34 = null
export const RaccoonAuthPlugin = async (args) => {
  try { if (args?.client) { __raccoonPluginClientV34 = args.client; globalThis.__raccoonPluginClientV34 = args.client } } catch {}
  const p = await __RaccoonAuthPluginInner(args || {})
  if (p && p.auth && typeof p.auth.loader === "function") {
    const origLoader = p.auth.loader
    p.auth.loader = async function (getAuth, ...rest) {
      const l = await origLoader.call(this, getAuth, ...rest)
      if (l && typeof l.fetch === "function") l.fetch = __rSrWrapFetch(l.fetch, getAuth, async (body) => { try { await args?.client?.auth?.set?.({ path: { id: "raccoon" }, body }) } catch {} }) // raccoon antirisk v3.3 final root seal (local patch)
      return l
    }
  }
  return p
}

// raccoon non-chat upstream proxy consistency v1 (local patch):
// Ensures non-chat API calls to xiaohuanxiong.com (model_catalog, points/balance, usage, auth refresh)
// use the SAME per-account fixed proxy as their chat traffic (matched by Bearer token -> account -> proxy),
// never silently leaking direct IP for non-chat when proxies are configured.
function __rSrJwtIdsV40(tok) {
  try {
    const p = String(tok || "").split(".")[1]
    if (!p) return []
    const j = JSON.parse(Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
    return ["sub", "uid", "id", "user_id"].map(k => j && j[k]).filter(v => v !== undefined && v !== null && String(v).length > 0).map(v => String(v))
  } catch { return [] }
}
function __rSrProxyForUrlAndHeaders(url, headersObj, bodyStr) {
  if (__raccoonAllDirectV5()) return "" // raccoon all-direct + per-profile fingerprint v5 (local patch)
  const h = headersObj || {}
  let auth = ""
  try { auth = (h.get ? (h.get("authorization") || h.get("Authorization")) : (h.authorization || h.Authorization)) || "" } catch {}
  const bearer = String(auth).replace(/^Bearer\s+/i, "").trim()
  const pool = __rSrPool()
  if (bearer) {
    const matched = pool.find(e => e.token === bearer && e.proxy)
    if (matched) return matched.proxy
    const ids = __rSrJwtIdsV40(bearer)
    if (ids.length) {
      const byId = pool.find(e => e.proxy && __rSrJwtIdsV40(e.token).some(x => ids.includes(x)))
      if (byId) return byId.proxy
    }
  }
  try {
    if (bodyStr && typeof bodyStr === "string" && bodyStr.includes("refresh_token")) {
      const rt = JSON.parse(bodyStr)?.refresh_token
      if (rt) {
        const cfg = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
        const raw = JSON.parse(readFileSync(cfg + "/plugin-auth.json", "utf8"))
        const px = __rSrProxies()
        for (const [k, v] of Object.entries(raw || {})) {
          if (!v || v.refresh !== rt || !v.access) continue
          const lbl = v.phone || (v.uid || k).slice(0, 14)
          const key = "pool:" + (v.uid || k).slice(0, 24)
          if (px[key]) return px[key] /* raccoon antirisk v3.4.5 round2 seal (local patch) */
          if (px[lbl]) return px[lbl]
        }
      }
    }
  } catch {}
  try {
    if (bearer) {
      const __pxNow = __rSrProxies()
      for (const __id of __rSrJwtIdsV40(bearer)) {
        const __u = __pxNow["pool:" + String(__id).slice(0, 24)]
        if (__u) return __u
      }
    }
  } catch {}
  // raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch): no global/ALS login-proxy fallback for unrelated non-chat traffic (login passes explicit proxy to exchangeAuthCode/apiGetJson)
  const px = __rSrProxies()
  if (px.default) return px.default
  try { return __raccoonDefaultProxyV1(__raccoonReadPxJsonV1()) } catch {} // raccoon per-account proxy binding fidelity v1 (local patch)
  const anyProxy = pool.find(e => e.proxy)
  return anyProxy ? anyProxy.proxy : ""
}
function __installRaccoonNonChatProxyBridge() {
  if (globalThis.__raccoonNonChatProxyBridgeInstalled) return
  globalThis.__raccoonNonChatProxyBridgeInstalled = true
  const orig = globalThis.fetch
  if (typeof orig !== "function") return
  globalThis.fetch = async function raccoonBridgedFetch(input, init = {}) { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    if (init && init[__v348BypassSym]) return orig.call(this, input, init)
    const url = input instanceof Request ? input.url : String(input)
    // Chat requests are already handled via __rSrUpstream (which sets its own proxy); avoid double-touch only non-chat here
    let isXiaohuanxiong = false
    try { isXiaohuanxiong = /(^|\.)xiaohuanxiong\.com$/.test(new URL(url).hostname) } catch {}
    if (!isXiaohuanxiong) return orig.apply(this, arguments)
    const hdrs = init?.headers || (input instanceof Request ? input.headers : undefined)
    // raccoon per-account proxy binding fidelity v1 (local patch)
    const hasExplicit = !!(init && Object.prototype.hasOwnProperty.call(init, "proxy"))
    const px = hasExplicit ? init.proxy : __rSrProxyForUrlAndHeaders(url, hdrs, typeof init?.body === "string" ? init.body : undefined)// raccoon audit hardening v40 (local patch)
    if (process.versions.bun) { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
      // Read Request body into bytes FIRST (avoids Bun 1.4.2 "Body object should not be disturbed or locked")
      const __bInitV348 = { ...(init || {}) }
      if (input instanceof Request) {
        __bInitV348.method = init?.method || input.method
        __bInitV348.headers = init?.headers ? new Headers(init.headers) : new Headers(input.headers)
        __bInitV348.signal = init?.signal || input.signal
        if (init?.body !== undefined) {
          __bInitV348.body = init.body
          if (typeof init.body !== "string" && !ArrayBuffer.isView(init.body) && !(init.body instanceof ArrayBuffer)) __bInitV348.duplex = "half"
        } else if (input.method !== "GET" && input.method !== "HEAD" && input.body) {
          __bInitV348.body = new Uint8Array(await input.arrayBuffer())
        }
      } else if (__bInitV348.body && typeof __bInitV348.body !== "string" && !ArrayBuffer.isView(__bInitV348.body) && !(__bInitV348.body instanceof ArrayBuffer)) {
        __bInitV348.duplex = "half"
      }
      delete __bInitV348.proxy
      const __pxUseV348 = hasExplicit ? init.proxy : px
      if (typeof __pxUseV348 === "string" && __pxUseV348) return __v347FetchProxied(url, __pxUseV348, __bInitV348)
      return __v347FetchDirect(url, __bInitV348)
    }
    return orig.apply(this, arguments)
  }
}
__installRaccoonNonChatProxyBridge()
// expose resolver on router state for deterministic offline verification
__rSrSt.resolveNonChatProxy = __rSrProxyForUrlAndHeaders

// ---- independent Firefox profile launcher for raccoon login v1 (local patch) ----
function __ffProxyPort() {
  // raccoon rate-limit park auto-resume & login proxy fix v1 (local patch)
  // Use pool-maintained healthy _可用线路[0] (e.g. 18301), never stale accounts.default (18325 is dead).
  try {
    const home = process.env.USERPROFILE || process.env.HOME || ""
    const cfg = process.env.MAGPIE_CONFIG_DIR || (home + "/.config/magpie")
    const j = JSON.parse(readFileSync(cfg + "/raccoon-proxies.json", "utf8"))
    const list = Array.isArray(j._可用线路) ? j._可用线路.map(x => x && x.proxy).filter(Boolean) : []
    const cand = [...list, "http://127.0.0.1:18301", "http://127.0.0.1:18300"]
    for (const u of cand) { try { const p = new URL(u).port; if (p && Number(p) !== 18325) return Number(p) } catch {} }
  } catch {}
  return 18301
}
function __ffProfilesRoot() {
  const home = process.env.USERPROFILE || process.env.HOME || ""
  return (process.env.MAGPIE_CONFIG_DIR || (home + "/.config/magpie")) + "/firefox-raccoon-profiles"
}

function __firefoxExePath() {
  const candidates = [
    process.env.RACCOON_FIREFOX_PATH || "",
    "D:/火狐浏览器/firefox.exe",
    "C:/Program Files/Mozilla Firefox/firefox.exe",
    "C:/Program Files (x86)/Mozilla Firefox/firefox.exe",
  ]
  for (const p of candidates) {
    if (!p) continue
    try { if (readFileSync(p, { encoding: "utf8", flag: "r" }) !== undefined || statSync(p).isFile()) return p } catch {}
  }
  return null
}

const __FF_UA_POOL = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
]
const __FF_ACCEPT_LANG = [
  "zh-CN,zh;q=0.9",
  "zh-CN,zh;q=0.9,en;q=0.8",
  "zh-CN,en-US;q=0.8,en;q=0.7",
  "zh;q=0.9,zh-CN;q=0.8,en;q=0.6",
  "zh-CN,zh;q=0.9,en-GB;q=0.7,en;q=0.6",
]
const __FF_SIZES = [[1200, 760]] // raccoon fast login supersede + 1200x760 window v1 (local patch)

function __launchRaccoonFirefoxProfile(url) {
  // raccoon camoufox anti-detect login v1 (local patch)
  const __camExe = process.env.RACCOON_USE_CAMOUFOX === "0" ? "" : "D:/Tools/camoufox/browser/camoufox.exe"
  const __useCam = (() => { try { return __camExe && statSync(__camExe).isFile() } catch { return false } })()
  const __resV40 = __rSrReserveLoginV40()
  const __portV40 = (__resV40 && __resV40.port) ? __resV40.port : (() => { try { const _j = JSON.parse(readFileSync((process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + '/.config/magpie')) + '/raccoon-proxies.json', 'utf8')); const _f = __rSrPxFirstFreeV40(__rSrPxAutoPoolV40(_j), _j.accounts || {}, __rSrPxUsedPortsV40(_j.accounts || {}, __rSrPxAutoPoolV40(_j), __rSrPxCleanResV40(_j))); return _f ? _f.port : __ffProxyPort() } catch { return __ffProxyPort() } })()
  const exe = __useCam ? __camExe : __firefoxExePath()
  if (!exe) { __rSrReleaseLoginV40({ reservation: __resV40 }); return null }
  try {
    const root = __useCam
      ? "D:/小浣熊养号/camoufox-profiles"
      : __ffProfilesRoot()
    mkdirSync(root, { recursive: true })
    const seed = Date.now() + Math.floor(Math.random() * 1000)
    const profileName = (__useCam ? "cf-" : "ff-login-") + new Date().toISOString().replace(/[-:T.Z]/g, "").slice(0, 14) + "-" + Math.floor(Math.random() * 900 + 100)
    const dir = process.env.RACCOON_ADOPT_PROFILE_DIR || (root + "/" + profileName)
    mkdirSync(dir, { recursive: true })
    const lang = __FF_ACCEPT_LANG[Math.floor(Math.random() * __FF_ACCEPT_LANG.length)]
    const sz = __FF_SIZES[seed % __FF_SIZES.length]
    const pacReturn = "PROXY 127.0.0.1:" + __portV40
    const pacBody = [
      "function FindProxyForURL(url, host) {",
      "  host = String(host).toLowerCase();",
      "  if (host === 'sta-volc.xiaohuanxiong.com' || host.endsWith('.sta-volc.xiaohuanxiong.com')) return 'DIRECT';",
      "  if (host === 'localhost' || host === '127.0.0.1') return 'DIRECT';",
      "  return " + JSON.stringify(pacReturn) + ";",
      "}"
    ].join("\n")
    writeFileSync(dir + "/raccoon.pac", pacBody, "utf8")
    const pacUrl = "file:///" + (dir + "/raccoon.pac").replace(/\\/g, "/")
    const prefs = [// raccoon audit hardening v40 (local patch)
      'user_pref("network.trr.mode", 5);',
      'user_pref("network.dns.disablePrefetch", true);',
      'user_pref("network.prefetch-next", false);',
      'user_pref("network.proxy.type", 2);',
      'user_pref("network.proxy.autoconfig_url", ' + JSON.stringify(pacUrl) + ');',
      'user_pref("network.proxy.socks_remote_dns", true);',
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("browser.tabs.warnOnClose", false);',
      'user_pref("browser.sessionstore.resume_from_crash", false);',
      'user_pref("privacy.resistFingerprinting", false);',
      'user_pref("media.peerconnection.enabled", false);',
      'user_pref("network.http.http3.enable", false);',
      'user_pref("network.http.alt-svc.enabled", false);',
      'user_pref("network.http.http3.allow_push", false);',
      'user_pref("browser.privatebrowsing.autostart", ' + (__useCam ? "false" : "true") + ');',
      'user_pref("intl.accept_languages", ' + JSON.stringify(lang) + ');',
      'user_pref("media.autoplay.default", 0);',
      'user_pref("signon.rememberSignons", false);',
      'user_pref("browser.startup.homepage", "about:blank");',
    ]
    if (!__useCam) prefs.push('user_pref("general.useragent.override", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0");')
    writeFileSync(dir + "/user.js", prefs.join("\n"), "utf8")
    try {
      const __xsP = dir + "/xulstore.json"
      let __xs = {}
      try { __xs = JSON.parse(readFileSync(__xsP, "utf8")) || {} } catch {}
      __xs["chrome://browser/content/browser.xhtml"] = Object.assign({}, __xs["chrome://browser/content/browser.xhtml"] || {}, { "main-window": { sizemode: "normal", screenX: "80", screenY: "50", width: "1200", height: "760" } })
      writeFileSync(__xsP, JSON.stringify(__xs), "utf8")
    } catch {}
    const ua = "camoufox-native"
    if (process.env.RACCOON_DISABLE_AUTO_LAUNCH === "1") return { dir, profileName, ua, lang, size: sz, at: Date.now(), engine: __useCam ? "camoufox" : "firefox", reservation: __resV40 || { port: __portV40, proxyUrl: "http://127.0.0.1:" + __portV40 } }
    import("node:child_process").then(({ spawn }) => {
      try {
        const child = spawn(exe, ["-no-remote", "-new-instance", "-profile", dir, "-width", String(sz[0]), "-height", String(sz[1]), url], { detached: true, stdio: "ignore", windowsHide: false, env: { ...process.env, CAMOU_CONFIG_1: "{\"window.outerWidth\":1200,\"window.outerHeight\":760,\"window.innerWidth\":1200,\"window.innerHeight\":676,\"window.screenX\":80,\"window.screenY\":50,\"screen.width\":1920,\"screen.height\":1080,\"screen.availWidth\":1920,\"screen.availHeight\":1040}" } } /* raccoon camoufox CAMOU_CONFIG 1200x760 v1 (local patch) */) /* raccoon camoufox visible window spawn fix v1 (local patch) */
        child.unref()
      } catch {}
    }).catch(() => {})
    // Always carry a concrete proxy target so login code-exchange goes through the same exit IP
    const effRes = __resV40 || { resId: "", port: __portV40, proxyUrl: "http://127.0.0.1:" + __portV40, fallbackShared: true }
    return { dir, profileName, ua, lang, size: sz, at: Date.now(), engine: __useCam ? "camoufox" : "firefox", reservation: effRes }
  } catch { return null }
}

// ---- raccoon chrome login helpers v1 (local patch) ----
import * as __crHttp from "node:http"
import * as __crCp from "node:child_process"
import * as __crFsNs from "node:fs"
const __crFs = __crFsNs
function __crCfgDir() {
  const home = process.env.USERPROFILE || process.env.HOME || ""
  return process.env.MAGPIE_CONFIG_DIR || (home + "/.config/magpie")
}
function __crLoginLogPath() { return __crCfgDir() + "/chrome-login.log" }
function __crMapPath() { return __crCfgDir() + "/chrome-login-accounts.json" }
function __crProfilesRoot() { return __crCfgDir() + "/chrome-login-profiles" }
function __crReadMap() {
  try {
    const m = JSON.parse(__crFs.readFileSync(__crMapPath(), "utf8"))
    return { byUid: (m && m.byUid) || {}, byPhone: (m && m.byPhone) || {} }
  } catch { return { byUid: {}, byPhone: {} } }
}
function __crWriteMap(m) {
  try {
    __crFs.mkdirSync(__crCfgDir(), { recursive: true })
    const tmp = __crMapPath() + ".tmp." + process.pid
    __crFs.writeFileSync(tmp, JSON.stringify(m, null, 2), "utf8")
    __crFs.renameSync(tmp, __crMapPath())
  } catch {}
}
function __crChromeExePath() {
  const home = process.env.LOCALAPPDATA || ""
  const cands = [
    process.env.RACCOON_CHROME_PATH || "",
    home ? home + "/Google/Chrome/Application/chrome.exe" : "",
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  ]
  for (const p of cands) {
    if (!p) continue
    try { if (__crFs.statSync(p).isFile()) return p } catch {}
  }
  return null
}
function __crFindFreePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer()
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => { const p = srv.address().port; srv.close(() => resolve(p)) })
  })
}
function __crHttpJson(port, path, method = "GET", timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const req = __crHttp.request({ host: "127.0.0.1", port, path, method, timeout: timeoutMs }, (res) => {
      let data = ""
      res.on("data", c => { data += c })
      res.on("end", () => {
        try { resolve(JSON.parse(data)) } catch { resolve({ raw: data, statusCode: res.statusCode }) }
      })
    })
    req.on("timeout", () => { req.destroy(new Error("cdp http timeout")) })
    req.on("error", reject)
    req.end()
  })
}
function __crPidUsingProfileDir(profileDir) {
  try {
    const { execFileSync } = __crCp
    const target = String(profileDir).replace(/\\/g, "/").toLowerCase()
    const out = execFileSync("powershell.exe", ["-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"], { windowsHide: true, timeout: 10000, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }) || ""
    let arr = []
    try { arr = JSON.parse(String(out).trim() || "[]") } catch {}
    if (!Array.isArray(arr)) arr = arr ? [arr] : []
    for (const p of arr) {
      const cmd = String(p?.CommandLine || "").replace(/\\/g, "/").toLowerCase()
      if (cmd.includes(target) && cmd.includes("--user-data-dir")) return Number(p.ProcessId) || 0
    }
  } catch {}
  return 0
}
// raccoon pipe cdp login v3 (local patch): CDP over pipe (no TCP debug port). One reader per child, registry keyed by pid.
function __crPipeEntryV3(child, pid) {
  const reg = globalThis.__crPipeRegV3 || (globalThis.__crPipeRegV3 = new Map())
  let e = reg.get(pid)
  if (e && !e.dead) return e
  e = { child, pid, seq: 1, pending: new Map(), buf: "", sessionId: "", targetId: "", onEvent: null, dead: false }
  const out = child.stdio[3], inp = child.stdio[4]
  inp.on("data", (chunk) => {
    e.buf += chunk.toString("utf8")
    let i
    while ((i = e.buf.indexOf("\0")) >= 0) {
      const raw = e.buf.slice(0, i); e.buf = e.buf.slice(i + 1)
      if (!raw) continue
      let msg; try { msg = JSON.parse(raw) } catch { continue }
      if (msg.id && e.pending.has(msg.id)) {
        const p = e.pending.get(msg.id); e.pending.delete(msg.id); clearTimeout(p.to)
        if (msg.error) p.reject(new Error(msg.error.message || "cdp error")); else p.resolve(msg.result)
      } else if (msg.method && typeof e.onEvent === "function") {
        try { if (!msg.sessionId || msg.sessionId === e.sessionId) e.onEvent(msg) } catch {}
      }
    }
  })
  const markDead = () => { e.dead = true; for (const [, p] of e.pending) { clearTimeout(p.to); try { p.reject(new Error("cdp pipe closed")) } catch {} } e.pending.clear() }
  inp.on("close", markDead)
  inp.on("error", markDead)
  child.on("exit", markDead)
  e.rawSend = (method, params, tmo, withSession) => new Promise((resolve, reject) => {
    if (e.dead) return reject(new Error("cdp pipe dead"))
    const id = e.seq++
    const to = setTimeout(() => { if (e.pending.has(id)) { e.pending.delete(id); reject(new Error("cdp cmd timeout " + method)) } }, tmo || 10000)
    e.pending.set(id, { resolve, reject, to })
    const m = { id, method, params: params || {} }
    if (withSession && e.sessionId) m.sessionId = e.sessionId
    try { out.write(JSON.stringify(m) + "\0") } catch (err) { clearTimeout(to); e.pending.delete(id); reject(err) }
  })
  reg.set(pid, e)
  return e
}
async function __crConnectPipeV3(child, pid, timeoutMs = 15000, preferredTargetId = "") {
  const e = __crPipeEntryV3(child, pid)
  const deadline = Date.now() + timeoutMs
  let page = null
  while (Date.now() < deadline && !e.dead) {
    try {
      const r = await e.rawSend("Target.getTargets", {}, 3000, false)
      const list = r?.targetInfos || []
      page = (preferredTargetId && list.find(t => t.targetId === preferredTargetId)) ||
             list.find(t => t.type === "page" && /xiaohuanxiong\.com/.test(String(t.url || ""))) ||
             list.find(t => t.type === "page" && !/^devtools:/.test(String(t.url || ""))) || null
      if (page) break
    } catch {}
    await new Promise(r => setTimeout(r, 400))
  }
  if (!page) throw new Error("no debuggable page target on pipe")
  const at = await e.rawSend("Target.attachToTarget", { targetId: page.targetId, flatten: true }, 5000, false)
  e.sessionId = at.sessionId
  e.targetId = page.targetId
  const __fpV5 = child.__crFpV5 || null // raccoon all-direct + per-profile fingerprint v5 (local patch)
  const api = {
    targetId: page.targetId,
    dp: 0,
    pipe: true,
    send(method, params = {}, tmo = 10000) {
      const browserLevel = /^(Target|Browser|SystemInfo)\./.test(method)
      return e.rawSend(method, params, tmo, !browserLevel)
    },
    close(keepPage = false) {
      if (!keepPage) {
        e.rawSend("Target.closeTarget", { targetId: e.targetId }, 3000, false).catch(() => {})
        setTimeout(() => { try { e.child.stdio[3].end() } catch {} try { e.child.stdio[4].destroy() } catch {} try { e.child.kill() } catch {} }, 1500).unref?.()
        setTimeout(() => { e.dead = true; try { globalThis.__crPipeRegV3?.delete(pid) } catch {} }, 2500).unref?.()
      } else {
        e.rawSend("Target.detachFromTarget", { sessionId: e.sessionId }, 3000, false).catch(() => {})
        e.sessionId = ""
        e.onEvent = null
      }
      for (const [, p] of e.pending) { clearTimeout(p.to); try { p.reject(new Error("cdp closed")) } catch {} }
      e.pending.clear()
    },
  }
  Object.defineProperty(api, "onEvent", { get: () => e.onEvent, set: (f) => { e.onEvent = f }, configurable: true })
  // raccoon pipe cdp login v3 (local patch): Runtime domain intentionally NOT enabled (Aliyun captcha console-getter detection).
  if (__fpV5) await __crApplyFingerprintV5(api, __fpV5) // raccoon all-direct + per-profile fingerprint v5 (local patch)
  await api.send("Network.enable", {}, 5000).catch(() => {})
  await api.send("Page.enable", {}, 5000).catch(() => {})
  return api
}
async function __crLaunchChrome(exe, dir, proxyUrl, startUrl) {
  try {
    if (typeof __crNoCdpV9Enabled === 'function' && __crNoCdpV9Enabled()) { const pr = __crLaunchPureChromeV9(exe, dir, proxyUrl, startUrl); return { ok: pr.ok, pid: pr.pid, alreadyPid: pr.alreadyPid, debugPort: 0, pureNativeV9: true } } // raccoon no-cdp pure native login v9 (local patch) chrome

    const { spawn } = __crCp
    __crFs.mkdirSync(dir, { recursive: true })
    // DevToolsActivePort from a previous run points to a stale port if no instance is running: remove before launch
    const alreadyPid = __crPidUsingProfileDir(dir)
    if (!alreadyPid) {
      try { __crFs.unlinkSync(dir + "/DevToolsActivePort") } catch {}
    }
    const usePipeV3 = process.env.RACCOON_LOGIN_CDP !== "1" && !alreadyPid // raccoon pipe cdp login v3 (local patch)
    const fpV5 = __crFingerprintV5(dir) // raccoon all-direct + per-profile fingerprint v5 (local patch)
    const dp = usePipeV3 ? 0 : await __crFindFreePort()
    const args = [
      "--user-data-dir=" + dir,
      ...(usePipeV3 ? ["--remote-debugging-pipe"] : ["--remote-debugging-port=" + dp, "--remote-allow-origins=*"]),
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-session-crashed-bubble",
      "--hide-crash-restore-bubble",
      "--lang=" + fpV5.lang,
      "--window-size=" + fpV5.w + "," + fpV5.h,
    ]
    if (proxyUrl) {
      args.push("--proxy-server=" + proxyUrl)
      args.push("--proxy-bypass-list=127.0.0.1;localhost")
    } else {
      args.push("--no-proxy-server")
    }
    args.push(startUrl)
    const child = spawn(exe, args, { detached: true, stdio: usePipeV3 ? ["ignore", "ignore", "ignore", "pipe", "pipe"] : "ignore", windowsHide: false })
    child.unref()
    const pid = child.pid || alreadyPid
    if (usePipeV3) { // raccoon pipe cdp login v3 (local patch)
      let ok = false
      try {
        const e = __crPipeEntryV3(child, pid)
        for (let i = 0; i < 30; i++) {
          try { const r = await e.rawSend("Target.getTargets", {}, 1500, false); if (r && Array.isArray(r.targetInfos)) { ok = true; break } } catch {}
          if (child.exitCode !== null && child.exitCode !== undefined) break
          await new Promise(r => setTimeout(r, 500))
        }
      } catch {}
      if (ok) { try { child.__crFpV5 = fpV5 } catch {} } // raccoon all-direct + per-profile fingerprint v5 (local patch)
      return { ok, pid, alreadyPid: alreadyPid || 0, debugPort: 0, pipeChild: ok ? child : null }
    }
    let actualDp = dp
    let ok = false
    for (let i = 0; i < 30; i++) {
      try {
        const v = await __crHttpJson(actualDp, "/json/version", "GET", 1500)
        if (v && (v.webSocketDebuggerUrl || v.Browser)) { ok = true; break }
      } catch {}
      await new Promise(r => setTimeout(r, 500))
    }
    if (!ok) {
      // Chrome may have forwarded to an already-running instance of this profile
      for (const candPort of [Number(String(__crFs.existsSync(dir + "/DevToolsActivePort") ? __crFs.readFileSync(dir + "/DevToolsActivePort", "utf8") : "").split(/\r?\n/)[0].trim()) || 0]) {
        if (!candPort) continue
        try {
          const v = await __crHttpJson(candPort, "/json/version", "GET", 2000)
          if (v && v.Browser) { actualDp = candPort; ok = true; break }
        } catch {}
      }
    }
    return { ok, pid, alreadyPid: alreadyPid || 0, debugPort: ok ? actualDp : 0 }
  } catch { return { ok: false, pid: 0, debugPort: 0 } }
}
async function __crConnectCdp(dp, timeoutMs = 15000, preferredTargetId = "") {
  const deadline = Date.now() + timeoutMs
  let page = null
  while (Date.now() < deadline) {
    try {
      const list = await __crHttpJson(dp, "/json/list", "GET", 2000)
      if (Array.isArray(list)) {
        page = (preferredTargetId && list.find(t => t.id === preferredTargetId)) ||
               list.find(t => t.type === "page" && /xiaohuanxiong\.com/.test(String(t.url || ""))) ||
               list.find(t => t.type === "page" && !/^devtools:/.test(String(t.url || ""))) || null
        if (page && page.webSocketDebuggerUrl) break
      }
    } catch {}
    await new Promise(r => setTimeout(r, 500))
  }
  if (!page || !page.webSocketDebuggerUrl) throw new Error("no debuggable page target on port " + dp)
  const ws = new WebSocket(page.webSocketDebuggerUrl)
  let seq = 1
  const pending = new Map()
  const api = {
    targetId: page.id,
    dp,
    onEvent: null,
    send(method, params = {}, tmo = 10000) {
      return new Promise((resolve, reject) => {
        const id = seq++
        const to = setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error("cdp cmd timeout " + method)) } }, tmo)
        pending.set(id, { resolve, reject, to })
        try { ws.send(JSON.stringify({ id, method, params })) } catch (e) { clearTimeout(to); pending.delete(id); reject(e) }
      })
    },
    close(keepPage = false) {
      if (!keepPage) { try { __crHttpJson(dp, "/json/close/" + encodeURIComponent(api.targetId), "GET", 2000).catch(() => {}) } catch {} }
      try { ws.close() } catch {}
      for (const [, p] of pending) { clearTimeout(p.to); try { p.reject(new Error("cdp closed")) } catch {} }
      pending.clear()
    },
  }
  ws.addEventListener("message", (ev) => {
    try {
      const msg = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data))
      if (msg.id && pending.has(msg.id)) {
        const p = pending.get(msg.id)
        pending.delete(msg.id)
        clearTimeout(p.to)
        if (msg.error) p.reject(new Error(msg.error.message || "cdp error"))
        else p.resolve(msg.result)
      } else if (msg.method && typeof api.onEvent === "function") {
        try { api.onEvent(msg) } catch {}
      }
    } catch {}
  })
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("cdp ws open timeout")), Math.min(8000, Math.max(2000, timeoutMs)))
    ws.addEventListener("open", () => { clearTimeout(to); resolve() })
    ws.addEventListener("error", () => { clearTimeout(to); reject(new Error("cdp ws error")) })
  })
  // raccoon stealth cdp v1 (local patch): Runtime domain intentionally NOT enabled — Aliyun captcha console-getter detection fires only with Runtime on; console diagnostics are replaced by netdiag Network response logging.
  await api.send("Network.enable", {}, 5000).catch(() => {})
  await api.send("Page.enable", {}, 5000).catch(() => {})
  return api
}
// raccoon all-direct + per-profile fingerprint v5 (local patch)
function __raccoonAllDirectV5() { return process.env.RACCOON_ALL_DIRECT !== "0" }
function __crFingerprintV5(dir) {
  try {
    try { __crFs.mkdirSync(dir, { recursive: true }) } catch {}
    const p = dir + "/fingerprint.json"
    if (__crFs.existsSync(p)) {
      const j = JSON.parse(__crFs.readFileSync(p, "utf8"))
      if (j && j.w) return j
    }
    const seedSrc = String(dir).split(/[\\/]/).pop() || String(Date.now())
    let h = 2166136261
    for (const ch of seedSrc) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0 }
    const rnd = (n) => { h = (Math.imul(h, 1664525) + 1013904223) >>> 0; return h % n }
    const sizes = [[1200, 820], [1280, 860], [1366, 900], [1440, 900], [1536, 864], [1600, 900]]
    const tzs = ["Asia/Shanghai", "Asia/Shanghai", "Asia/Shanghai", "Asia/Hong_Kong", "Asia/Taipei", "Asia/Singapore"]
    const langs = [["zh-CN", ["zh-CN", "zh", "en"]], ["zh-CN", ["zh-CN", "zh"]], ["zh-CN", ["zh-CN", "zh", "en-US", "en"]]]
    const gpus = [["Intel Inc.", "Intel(R) UHD Graphics 630"], ["Intel Inc.", "Intel(R) Iris(R) Xe Graphics"], ["Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0)"], ["Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0)"]]
    const [w, hh] = sizes[rnd(sizes.length)]
    const lg = langs[rnd(langs.length)]
    const gl = gpus[rnd(gpus.length)]
    const j = { w, h: hh, tz: tzs[rnd(tzs.length)], lang: lg[0], langs: lg[1], glv: gl[0], glr: gl[1], hc: [4, 8, 8, 12, 16][rnd(5)], dm: [4, 8, 8, 16][rnd(4)], createdAt: Date.now() }
    try { __crFs.writeFileSync(p, JSON.stringify(j, null, 1)) } catch {}
    return j
  } catch { return { w: 1200, h: 820, tz: "Asia/Shanghai", lang: "zh-CN", langs: ["zh-CN", "zh"], glv: "Intel Inc.", glr: "Intel(R) UHD Graphics 630", hc: 8, dm: 8 } }
}
function __crFpScriptV5(fp) {
  return "(" + function (fp) {
    try {
      Object.defineProperty(navigator, "language", { get: () => fp.lang })
      Object.defineProperty(navigator, "languages", { get: () => fp.langs })
      Object.defineProperty(navigator, "hardwareConcurrency", { get: () => fp.hc })
      Object.defineProperty(navigator, "deviceMemory", { get: () => fp.dm })
      const gp = WebGLRenderingContext.prototype.getParameter
      WebGLRenderingContext.prototype.getParameter = function (p) { if (p === 37445) return fp.glv; if (p === 37446) return fp.glr; return gp.call(this, p) }
      if (typeof WebGL2RenderingContext !== "undefined") {
        const gp2 = WebGL2RenderingContext.prototype.getParameter
        WebGL2RenderingContext.prototype.getParameter = function (p) { if (p === 37445) return fp.glv; if (p === 37446) return fp.glr; return gp2.call(this, p) }
      }
    } catch {}
  } + ")(" + JSON.stringify(fp) + ")"
}
async function __crApplyFingerprintV5(api, fp) {
  // raccoon bare-fingerprint sms fix v7 (local patch): real Chrome is self-consistent; spoofing is a FeiLin detection vector
  if (process.env.RACCOON_FP_MODE !== "spoof") return
  try { await api.send("Emulation.setTimezoneOverride", { timezoneId: fp.tz }, 3000) } catch {}
  try { await api.send("Emulation.setLocaleOverride", { locale: fp.lang }, 3000) } catch {}
  try { await api.send("Page.addScriptToEvaluateOnNewDocument", { source: __crFpScriptV5(fp) }, 3000) } catch {}
}
function __crPickProxy(opts, phone) {
  if (__raccoonAllDirectV5()) return "" // raccoon all-direct + per-profile fingerprint v5 (local patch)
  if (process.env.RACCOON_LOGIN_DIRECT === "1") return ""
  if (opts && typeof opts.proxyUrl === "string" && opts.proxyUrl) {
    return opts.proxyUrl === "direct" ? "" : opts.proxyUrl
  }
  if (process.env.RACCOON_LOGIN_PROXY) return process.env.RACCOON_LOGIN_PROXY
  if (phone) {
    try {
      const r = __raccoonResolveLoginProxyV1(phone) // raccoon per-account proxy binding fidelity v1 (local patch)
      if (r && (r.proxy || r.bound)) return r.proxy || ""
    } catch {}
  }
  if (process.env.RACCOON_LOGIN_POOL_DEFAULT === "1") { // raccoon login direct-by-default v4 (local patch)
    try { return "http://127.0.0.1:" + __ffProxyPort() } catch { return "http://127.0.0.1:18301" }
  }
  return "" // raccoon login direct-by-default v4 (local patch): unbound/new accounts log in via home broadband (best captcha reputation); bindings above still win
}
async function __launchRaccoonChromeProfile(url, opts = {}) {
  const exe = __crChromeExePath()
  if (!exe) return null
  const phone = String(opts.phone || process.env.RACCOON_LOGIN_PHONE || "").trim()
  const map = __crReadMap()
  const existing = phone ? (map.byPhone[phone] || null) : null
  let dir = existing?.profileDir || ""
  if (process.env.RACCOON_CHROME_PROFILE_DIR) dir = process.env.RACCOON_CHROME_PROFILE_DIR
  if (!dir) {
    __crFs.mkdirSync(__crProfilesRoot(), { recursive: true })
    const profileName = "cs-" + new Date().toISOString().replace(/[-:T.Z]/g, "").slice(0, 14) + "-" + Math.floor(Math.random() * 900 + 100)
    dir = __crProfilesRoot() + "/" + profileName
  }
  __crFs.mkdirSync(dir, { recursive: true })
  const profileName = dir.replace(/[\\/]+$/, "").split(/[\\/]/).pop()
  let proxyUrl = __crPickProxy(opts, phone)
  if (!(opts && opts.proxyUrl) && !process.env.RACCOON_LOGIN_PROXY && proxyUrl) {
    try {
      const j = JSON.parse(readFileSync(__crCfgDir() + "/raccoon-proxies.json", "utf8"))
      const acc = j?.accounts || {}
      if (existing?.uid && acc["pool:" + String(existing.uid).slice(0, 24)]) proxyUrl = acc["pool:" + String(existing.uid).slice(0, 24)]
      else if (phone && acc[phone]) proxyUrl = acc[phone]
    } catch {}
  }
  const port = proxyUrl ? (Number((proxyUrl.match(/:(\d+)(?:\/.*)?$/) || [])[1]) || 0) : 0
  const info = {
    explicitProxy: !!(opts && opts.proxyUrl) || !!process.env.RACCOON_LOGIN_PROXY, // raccoon per-account proxy binding fidelity v1 (local patch)
    dir,
    profileName,
    engine: "chrome",
    ua: "chrome-native",
    size: [1200, 820],
    at: Date.now(),
    proxyPort: port,
    direct: !proxyUrl,
    initialXhxSub: "",
    reservation: { resId: "", port: port || 0, proxyUrl: proxyUrl || "" },
  }
  const r = await __crLaunchChrome(exe, dir, proxyUrl, url)
  info.pid = r.pid
  info.debugPort = r.debugPort
  info.alreadyPid = r.alreadyPid
  info.cdpReady = r.ok
  info.pipeChild = r.pipeChild || null // raccoon pipe cdp login v3 (local patch)
  if (r.ok) {
    try {
      const cdp0 = r.pipeChild ? await __crConnectPipeV3(r.pipeChild, r.pid, 6000) : await __crConnectCdp(r.debugPort, 6000)
      const cr = await cdp0.send("Network.getAllCookies", {}, 5000)
      const ck0 = (cr?.cookies || []).find(c => c.name === "xhx_token" && String(c.domain || "").includes("xiaohuanxiong.com") && c.value)
      if (ck0) info.initialXhxSub = String(decodeJwtClaims(String(ck0.value).replace(/^Bearer\s+/i, ""))?.sub || "")
      // Navigate the controlled page to our exact authorize URL (in case Chrome reused an existing tab)
      await cdp0.send("Page.navigate", { url }, 8000).catch(() => {})
      info._keepTargetId = cdp0.targetId
      cdp0.close(true)
    } catch {}
  }
  return info
}
function __crCommitProxyBinding(info, result) {
  try {
    const proxyUrl = info?.reservation?.proxyUrl || ""
    const cfgDir = __crCfgDir()
    const pxFile = cfgDir + "/raccoon-proxies.json"
    const lockDir = __rSrPxLockV40(cfgDir)
    if (!lockDir) return
    try {
      const j = JSON.parse(readFileSync(pxFile, "utf8"))
      const acc = Object.assign({}, j.accounts || {})
      if (proxyUrl) {
        const putIfFreeV1 = (k) => { if (!k) return; if (!acc[k] || acc[k] === proxyUrl || info.explicitProxy) acc[k] = proxyUrl } // raccoon per-account proxy binding fidelity v1 (local patch)
        if (result.phone) putIfFreeV1(String(result.phone))
        if (result.uid) putIfFreeV1("pool:" + String(result.uid).slice(0, 24))
      }
      j.accounts = acc
      __rSrPxWriteAtomicV40(pxFile, j, cfgDir)
    } catch {} finally { __rSrPxUnlockV40(lockDir) }
  } catch {}
}
function __crRecordChromeAccount(info, result) {
  if (!info || !result) return
  try {
    const map = __crReadMap()
    const entry = {
      profileDir: info.dir,
      profileName: info.profileName || "",
      browser: "chrome",
      proxyUrl: info?.reservation?.proxyUrl || "",
      proxyPort: info?.proxyPort || info?.reservation?.port || 0,
      direct: !!info.direct,
      phone: result.phone || "",
      uid: result.uid || "",
      updatedAt: Date.now(),
    }
    if (result.uid) map.byUid[result.uid] = entry
    if (result.phone) map.byPhone[result.phone] = entry
    __crWriteMap(map)
    try {
      const idxPath = __crProfilesRoot() + "/profiles-index.json"
      let idx = {}
      try { idx = JSON.parse(readFileSync(idxPath, "utf8")) } catch {}
      idx[info.profileName] = Object.assign({}, entry)
      writeFileSync(idxPath, JSON.stringify(idx, null, 2), "utf8")
    } catch {}
  } catch {}
  __crCommitProxyBinding(info, result)
}
// raccoon antirisk v3.4.2 checkin immediate & login ctx seal (local patch)
function __rSrCheckinMapPathV342() { const cfg = process.env.MAGPIE_CONFIG_DIR || (__crCfgDir()); return cfg + "/chrome-checkin-profiles.json" }
function __rSrReadCheckinMapV342() {
  try { const m = JSON.parse(__crFs.readFileSync(__rSrCheckinMapPathV342(), "utf8")); return (m && m.byUid) || {} } catch { return {} }
}
function __rSrOpenCheckinChromeNativeV1ImplV342(accountAuth) { // raccoon manual checkin pure native chrome popup v1 (local patch)
  return (async () => {
  const auth = accountAuth || {}
  let tok = auth.access || ""
  if (!tok) return { message: "该账号没有可用登录态（请先登录）", messages: { zh: "该账号没有可用登录态（请先登录）" } }
  let uid = auth.uid || "", phone = auth.phone || ""
  try { const cl = decodeJwtClaims(tok) || {}; if (!uid) uid = cl.sub || ""; if (!phone) phone = cl.phone || cl.phone_number || "" } catch {}
  if (!uid) uid = "u-" + createHash("sha256").update(String(phone || tok)).digest("hex").slice(0, 16)
  // Dedicated check-in profile map & directory: NEVER write chrome-login-accounts.json (keeps v9 login profile & proxy binding untouched).
  const map = __rSrReadCheckinMapV342()
  const hashKey = createHash("sha256").update(String(uid)).digest("hex").slice(0, 16)
  let dir = map[uid] || (__crProfilesRoot() + "/ck-" + hashKey)
  // Never reuse a login-managed directory even if map was hand-edited: ensure dir is a ck- directory under profiles root
  const root = __crProfilesRoot()
  if (!String(dir).startsWith(root + "/ck-")) dir = root + "/ck-" + hashKey
  try {
    if (map[uid] !== dir) {
      map[uid] = dir
      __crFs.mkdirSync(root, { recursive: true })
      const mp = __rSrCheckinMapPathV342()
      const tmp = mp + ".tmp." + process.pid
      __crFs.writeFileSync(tmp, JSON.stringify({ byUid: map }, null, 2), "utf8")
      __crFs.renameSync(tmp, mp)
    }
  } catch {}
  __crFs.mkdirSync(dir, { recursive: true })
  const startUrl = process.env.RACCOON_CHECKIN_OPEN_URL_OVERRIDE || "https://www.xiaohuanxiong.com/work?lang=zh"
  const proxyUrl = "" // owner policy: direct connection
  const __pyRaw = [
    (process.env.LOCALAPPDATA || (__rSrHome() + "/AppData/Local")) + "/Programs/Python/Python311/python.exe",
    (__rSrHome() + "/AppData/Local/Programs/Python/Python311/python.exe"),
    "python",
  ]
  const pyCandidates = []
  for (const __x of __pyRaw) { const __n = __x.split(String.fromCharCode(92)).join("/"); if (!pyCandidates.some((y) => y.toLowerCase() === __n.toLowerCase())) pyCandidates.push(__n) }
  const { spawn: __spC } = await import("node:child_process")
  let lastErr = ""
  for (const py of pyCandidates.slice(0, 2)) { /* raccoon antirisk v3.4.5 round2 seal (local patch) */
    try {
      if (py !== "python" && !__crFs.existsSync(py)) continue
      const out = await new Promise((resolve) => {
        const childEnv = { ...process.env, NO_PROXY: "127.0.0.1,localhost,::1", HTTP_PROXY: "", HTTPS_PROXY: "", http_proxy: "", https_proxy: "" }
        if (process.env.RACCOON_CHECKIN_OPEN_URL_OVERRIDE) childEnv.RACCOON_CHECKIN_OPEN_URL_OVERRIDE = process.env.RACCOON_CHECKIN_OPEN_URL_OVERRIDE
        if (process.env.RACCOON_SEED_COOKIE_DOMAIN_OVERRIDE) childEnv.RACCOON_SEED_COOKIE_DOMAIN_OVERRIDE = process.env.RACCOON_SEED_COOKIE_DOMAIN_OVERRIDE
        const child = __spC(py, ["-I", "-X", "utf8", __bundledScriptsDir ? (__bundledScriptsDir + "/rac_chrome_seed_login.py") : "D:/Tools/raccoon-no-cdp/rac_chrome_seed_login.py", dir, "-", startUrl, proxyUrl || "direct"], { windowsHide: false, detached: true, env: childEnv, stdio: ["pipe", "pipe", "pipe"] })
        try { child.stdin.on("error", () => {}); child.stdin.end(String(tok)) } catch {}
        let so = "", se = "", done = false
        const finish = (val) => { if (done) return; done = true; try { clearTimeout(t) } catch {} try { child.stdout.destroy() } catch {} try { child.stderr.destroy() } catch {} resolve(val) }
        const t = setTimeout(() => { try { __cp347.spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 5000 }) } catch {} try { child.kill() } catch {} finish({ ok: false, timeout: true, err: "seed timeout (15s, process tree cleaned)" }) }, 15000) /* raccoon antirisk v3.4.5 round2 seal (local patch) */ /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
        child.stdout.on("data", (d) => {
          so += String(d)
          for (const line of String(so || "").split("\n")) {
            try { const j = JSON.parse(line.trim()); if (j && typeof j === "object" && ("ok" in j)) return finish(j.ok ? { ok: true, pid: j.pid, seeded: j.seeded, reused: j.reused_running } : { ok: false, err: String(j.error || j.err || "seed failed").slice(0, 180) }) } catch {}
          }
        })
        child.stderr.on("data", (d) => { se += String(d) })
        child.on("error", (e) => { finish({ ok: false, err: String(e?.message || e) }) })
        child.on("close", (code) => {
          const line = String(so || "").trim().split("\n").filter(Boolean).pop() || ""
          try { const j = JSON.parse(line); if (j && j.ok) return finish({ ok: true, pid: j.pid, seeded: j.seeded, reused: j.reused_running }) } catch {}
          finish({ ok: false, err: (se || so || ("exit " + code)).slice(0, 180) })
        })
      })
      if (out.ok) {
        const msg = "已打开带该账号最新登录态的 Chrome 工作台" + "（账号：" + (phone || String(uid).slice(-8)) + "，直连纯原生 Chrome）。在网页里点「领取积分」完成滑块即可。"
        return { message: msg, messages: { zh: msg }, opened: true }
      }
      lastErr = String(out.err || "").split(String(tok)).join("***").slice(0, 160)
      if (out.timeout) break /* raccoon antirisk v3.4.7 comprehensive seal (local patch) */
    } catch (e) { lastErr = String(e?.message || e).split(String(tok)).join("***").slice(0, 160) }
  }
  const __failMsg = "未能拉起 Chrome 窗口" + (lastErr ? "（" + lastErr + "）" : "") + "，可再点一次重试"
  return { message: __failMsg, messages: { zh: __failMsg } }
  })()
}
const __inflightOpV342 = globalThis.__raccoonCheckinInflightV342 || (globalThis.__raccoonCheckinInflightV342 = new Map())
async function __rSrOpenCheckinChromeNativeV1(accountAuth) {
  const k = String(accountAuth?.uid || accountAuth?.phone || (accountAuth?.access || "").slice(-16) || "default")
  const prev = __inflightOpV342.get(k)
  if (prev) return prev
  const p = __rSrOpenCheckinChromeNativeV1ImplV342(accountAuth).finally(() => { try { if (__inflightOpV342.get(k) === p) __inflightOpV342.delete(k) } catch {} })
  __inflightOpV342.set(k, p)
  return p
}

async function __crOpenAccountBrowser(accountAuth) {
  try { return await __rSrOpenCheckinChromeNativeV1(accountAuth) } catch (e) {
    const m = "打开该账号浏览器失败：" + (e?.message || String(e))
    return { message: m, messages: { zh: m } } // never return url (host would open default Edge without login state)
  }
}
async function __crOpenAccountBrowserLegacyV1(accountAuth) {
  const tok = accountAuth?.access || ""
  if (!tok) return null
  const cl = decodeJwtClaims(tok) || {}
  const uid = accountAuth?.uid || cl.sub || ""
  const phone = accountAuth?.phone || cl.phone || cl.phone_number || ""
  const map = __crReadMap()
  const entry = (uid && map.byUid[uid]) || (phone && map.byPhone[phone]) || null
  if (!entry || !entry.profileDir) return null // caller falls back to legacy Camoufox opener
  const exe = __crChromeExePath()
  if (!exe) return null
  const proxyUrl = __raccoonAllDirectV5() ? "" : (entry.direct ? "" : (entry.proxyUrl || "")) // raccoon all-direct + per-profile fingerprint v5 (local patch)
  const dir = entry.profileDir
  __crFs.mkdirSync(dir, { recursive: true })
  const startUrl = "https://www.xiaohuanxiong.com/work?lang=zh"
  const r = await __crLaunchChrome(exe, dir, proxyUrl, startUrl)
  if (r.ok) {
    try {
      const cdp = r.pipeChild ? await __crConnectPipeV3(r.pipeChild, r.pid, 8000) : await __crConnectCdp(r.debugPort, 8000) // raccoon pipe cdp login v3 (local patch)
      await cdp.send("Network.setCookie", { name: "xhx_token", value: tok, domain: ".xiaohuanxiong.com", path: "/", secure: true, httpOnly: true, sameSite: "Lax" }, 5000)
      await cdp.send("Page.navigate", { url: startUrl }, 8000).catch(() => {})
      cdp.close(false)
    } catch {}
  }
  const msg = "已在 Chrome 打开该账号的小浣熊工作台（账号：" + (phone || String(uid).slice(-8)) + "，" + (proxyUrl ? "出口代理 " + proxyUrl : "直连") + "）。若页面仍显示未登录，请刷新一下。"
  return { message: msg, messages: { zh: msg } }
}

function __recordFirefoxProfileAccount(info, result) {
  if (!info || !result) return
  const root = __ffProfilesRoot()
  const idxPath = root + "/profiles-index.json"
  let idx = {}
  try { idx = JSON.parse(readFileSync(idxPath, "utf8")) } catch {}
  idx[info.profileName] = { ...info, phone: result?.phone || "", uid: result?.uid || "", accountId: result?.accountId || "" }
  writeFileSync(idxPath, JSON.stringify(idx, null, 1), "utf8")
  try {
    const camMapPath = "D:/小浣熊养号/camoufox-accounts.json"
    let m = { byUid: {}, byPhone: {} }
    try { m = JSON.parse(readFileSync(camMapPath, "utf8")) } catch {}
    m.byUid = m.byUid || {}; m.byPhone = m.byPhone || {}
    const entry = { profileDir: info.dir, profileName: info.profileName || "", proxyUrl: info?.reservation?.proxyUrl || "", proxyPort: info?.reservation?.port || 0, phone: result?.phone || "", uid: result?.uid || "", updatedAt: Date.now() }
    if (result?.uid) m.byUid[result.uid] = entry
    if (result?.phone) m.byPhone[result.phone] = entry
    writeFileSync(camMapPath, JSON.stringify(m, null, 2), "utf8")
  } catch {}
}

import { spawn as __spawnV41 } from "node:child_process"
function __rSrKickPoolHealV41() {
  if (globalThis.__raccoonPoolHealKickAt && Date.now() - globalThis.__raccoonPoolHealKickAt < 60000) return
  globalThis.__raccoonPoolHealKickAt = Date.now()
  try {
    const script = "D:/Tools/raccoon-pool/start-pool-hidden.vbs"
    if (__fsNsV39.existsSync(script)) { const p = __spawnV41("wscript.exe", [script], { detached: true, stdio: "ignore", windowsHide: true }); p.unref() }
  } catch {}
}
function __rSrInstallControlUaV41() { // raccoon antirisk v3.4 official parity root seal (local patch) (root seal: h.clear crash + UA purity)
  if (globalThis.__raccoonCtrlUaV41Installed) return
  globalThis.__raccoonCtrlUaV41Installed = true
  const prev = globalThis.fetch
  globalThis.fetch = async function raccoonControlUaFetch(input, init = {}) { /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */
    if (init && init[__v348BypassSym]) return prev.call(this, input, init)
    const url = input instanceof Request ? input.url : String(input)
    let isCtrl = false
    try { const u = new URL(url); isCtrl = /(^|\.)xiaohuanxiong\.com$/.test(u.hostname) && !u.pathname.endsWith("/chat/completions") } catch {}
    if (!isCtrl) return prev.apply(this, arguments)
    let tok = ""
    try {
      const inH = new Headers(init?.headers || (input instanceof Request ? input.headers : undefined))
      const a = inH.get("authorization") || ""
      if (/^Bearer\s+/i.test(a)) tok = a.replace(/^Bearer\s+/i, "").trim()
    } catch {}
    const method = String(init?.method || (input instanceof Request ? input.method : "GET") || "GET").toUpperCase()
    const hasBody = init?.body !== undefined || (!!input && input instanceof Request && method !== "GET" && method !== "HEAD" && !!input.body)
    const __inHV345 = (() => { try { return new Headers(init?.headers || (input instanceof Request ? input.headers : undefined)) } catch { return undefined } })()
    /* raccoon antirisk v3.4.8 bridge-lock-body-nonstream seal (local patch) */ if (url.includes("/api/web/auth/v1/iam/confirm")) {
      const __ih = new Headers(init?.headers || (input instanceof Request ? input.headers : undefined))
      const __pureH = { "Content-Type": "application/json" }
      const __authH = __ih.get("authorization") || (tok ? "Bearer " + tok : "")
      if (__authH) __pureH.Authorization = __authH
      let __cBody = init?.body !== undefined ? init.body : undefined
      if (__cBody === undefined && input instanceof Request && method !== "GET" && method !== "HEAD") __cBody = new Uint8Array(await input.arrayBuffer())
      return prev.call(this, url, { method: "POST", headers: __pureH, body: __cBody ?? "{}", redirect: "error", credentials: "omit", cache: "no-store", signal: init?.signal || undefined })
    }
    const __cleanCtrlH = __rSrCleanCtrlFetchHeadersV34(__inHV345, method, hasBody, tok) /* raccoon antirisk v3.4.5 round2 seal (local patch) */
    const nextInit = { ...(init || {}), method, headers: __cleanCtrlH }
    if (hasBody) {
      if (init?.body !== undefined) {
        nextInit.body = init.body
        if (typeof init.body !== "string" && !ArrayBuffer.isView(init.body) && !(init.body instanceof ArrayBuffer)) nextInit.duplex = "half"
      } else if (input instanceof Request) {
        try { nextInit.body = new Uint8Array(await input.arrayBuffer()) } catch {}
      }
    }
    return prev.call(this, url, nextInit)
  }
}
__rSrInstallControlUaV41()
__rSrInstallControlUaV41()
__rSrSt.v41 = { cfg: __rSrCfgV41, budgetCheck: __rSrBudgetCheckV41, estTokens: __rSrEstTokensV41, sessId: __rSrSessIdV41, recordTokens: __rSrRecordTokensV41, pick: __rSrPick, healthy: __rSrHealthy, pool: __rSrPool, st: __rSrSt, chat: __rSrChat }

// raccoon cross-validated scheduler v41 (local patch)


// ---- raccoon audit p1-p5 + thinking cache persist v1 (local patch) helpers ----
function __thCachePathP15() {
  return globalThis.__thCacheFileOverride || "D:/小浣熊养号/model-thinking-cache.json"
}
function __rSrNormThinkingV34(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  const rawLevels = Array.isArray(raw.levels) ? raw.levels : (Array.isArray(raw.display_levels) ? raw.display_levels : [])
  const levels = rawLevels.map((l) => {
    if (typeof l === "string" || typeof l === "number") { const v = String(l).trim(); return v ? { value: v, label: v } : null }
    const value = String(l?.value ?? l?.level ?? "").trim()
    const label = String(l?.label ?? value).trim()
    return value ? { value, label } : null
  }).filter(Boolean)
  const supported = raw.supported === true || levels.length > 0
  const canDisable = raw.canDisable !== undefined ? raw.canDisable === true : raw.can_disable === true
  const defaultLevel = String(raw.defaultLevel ?? raw.default_level ?? "").trim()
  if (!supported && !levels.length) return null
  return { supported, canDisable, defaultLevel, levels }
}
function __thPersistCatalogModels(models) {
  const list = Array.isArray(models) ? models : []
  const fresh = {}
  for (const m of list) { if (m && m.id && m.thinking) { const nt = __rSrNormThinkingV34(m.thinking); if (nt) fresh[String(m.id)] = nt } }
  if (!Object.keys(fresh).length) return false
  const fp = __thCachePathP15()
  const __FS__ = __fsNsV39
  let old = { models: {} }
  try { old = JSON.parse(__FS__.readFileSync(fp, "utf8")) || old } catch {}
  const merged = Object.assign({}, old.models || {})
  for (const [k, v] of Object.entries(merged)) { const nt = __rSrNormThinkingV34(v); if (nt) merged[k] = nt; else delete merged[k] }
  Object.assign(merged, fresh)
  const tmp = fp + ".tmp-" + process.pid + "-" + Math.random().toString(36).slice(2, 10)
  try { __FS__.writeFileSync(tmp, JSON.stringify({ models: merged, at: Date.now() }), "utf8"); __FS__.renameSync(tmp, fp) }
  catch { try { __FS__.unlinkSync(tmp) } catch {} return false }
  return true
}

async function __p15ProbePortOnce(port, timeoutMs = 1200) { // raccoon audit p0 pac & http probe & atomic park v1 (local patch)
  return (async () => {
    try {
      const res = await fetch("https://www.xiaohuanxiong.com/", { proxy: "http://127.0.0.1:" + Number(port), signal: AbortSignal.timeout(Math.max(Number(timeoutMs) || 0, 8000)), headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0" } })
      try { await res.body?.cancel() } catch {}
      return res.status >= 200 && res.status < 400
    } catch { return false }
  })()
}

function __p15LivePoolUrls(autoPool) {
  const list = (Array.isArray(autoPool) ? autoPool : []).filter(Boolean)
  if (!list.length) return []
  const now = Date.now()
  globalThis.__p15SlotCache = globalThis.__p15SlotCache || { at: 0, alive: {} }
  const c = globalThis.__p15SlotCache
  if (now - Number(c.at || 0) > 60000 && !globalThis.__p15SlotProbing) {
    globalThis.__p15SlotProbing = true
    Promise.all(list.map(async (u) => {
      const p = __rSrPxExtractPortV40(u)
      return [u, p ? await __p15ProbePortOnce(p, 1200) : false]
    })).then(pairs => {
      const alive = {}
      for (const [u, ok] of pairs) alive[u] = ok
      globalThis.__p15SlotCache = { at: Date.now(), alive }
      globalThis.__p15SlotProbing = false
    }).catch(() => { globalThis.__p15SlotProbing = false })
  }
  // First call before first probe completes: trust ports unless proven dead by a completed probe
  const known = c.alive || {}
  const filtered = list.filter(u => known[u] !== false)
  return filtered
}

function __p15OverflowPick(urls, acc, extraCounts = {}) {
  const pool = (Array.isArray(urls) && urls.length) ? urls : []
  if (!pool.length) return { url: "", port: 0 }
  const counts = {}
  for (const u of pool) { const p = String(__rSrPxExtractPortV40(u)); counts[p] = 0 }
  for (const [k, u] of Object.entries(acc || {})) {
    if (k === "default" || k.startsWith("_")) continue
    const p = String(__rSrPxExtractPortV40(u))
    if (p in counts) counts[p] += 1
  }
  for (const [p, w] of Object.entries(extraCounts || {})) { if (p in counts) counts[p] += Number(w) || 0 }
  const start = (Number(globalThis.__p15Rr || 0) + 1)
  globalThis.__p15Rr = start
  let bestUrl = pool[0], bestP = String(__rSrPxExtractPortV40(bestUrl)), bestC = Infinity
  for (let i = 0; i < pool.length; i++) {
    const u = pool[(start + i) % pool.length]
    const p = String(__rSrPxExtractPortV40(u))
    const c = counts[p] || 0
    if (c < bestC) { bestC = c; bestUrl = u; bestP = p }
  }
  return { url: bestUrl, port: Number(bestP) }
}

Object.assign(_internal, {
  __p15Test: {
    keepCatalog, __thPersistCatalogModels, __camV1WriteProfileNet,
    __rSrPxCleanResV40, __rSrReserveLoginV40, __rSrCommitLoginV40, __rSrAutoAssignProxiesV39,
    __rSrProxyForUrlAndHeaders, __p15OverflowPick, __p15LivePoolUrls, __p15ProbePortOnce,
    __resetSlotCache: (aliveMap = {}) => { globalThis.__p15SlotCache = { at: Date.now(), alive: aliveMap } },
  }
})



// ---- raccoon model switch adaptive sync v1 (local patch) ----
function __adaptiveSyncTickedModels(opts = {}) {
  try {
    const __fsA = process.getBuiltinModule ? process.getBuiltinModule("node:fs") : null
    if (!__fsA) return { ok: false, reason: "no fs" }
    const cfgDir = opts.cfgDir || process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const fp = cfgDir + "/providers.json"
    let st = __fsA.statSync(fp)
    const force = !!opts.force
    if (!force && globalThis.__modelAdaptLastMtime === st.mtimeMs && Date.now() - (globalThis.__modelAdaptLastRun || 0) < 60000) {
      return { ok: true, skipped: true }
    }
    const raw = __fsA.readFileSync(fp, "utf8")
    const doc = JSON.parse(raw)
    const provs = Array.isArray(doc?.providers) ? doc.providers : []
    const rp = provs.find(p => p && p.id === "raccoon")
    const ticked = rp && Array.isArray(rp.models) ? rp.models.map(v => String(v)) : []
    if (!ticked.length) {
      globalThis.__modelAdaptLastMtime = st.mtimeMs
      globalThis.__modelAdaptLastRun = Date.now()
      return { ok: true, changed: 0, reason: "no ticked raccoon models; left untouched" }
    }
    const tickedSet = new Set(ticked)
    const prefer = ["sn-kimi-k3-2-flash", "sn-minimax-m4", "sn-qwen4-max"]
    const fallbackModel = prefer.find(id => tickedSet.has(id)) || ticked[0]
    let classifierFixes = 0
    let groupFixes = 0
    const walk = (node) => {
      if (!node || typeof node !== "object") return
      if (Array.isArray(node)) { for (const x of node) walk(x); return }
      for (const k of Object.keys(node)) {
        const v = node[k]
        if (k === "classifier" && typeof v === "string") {
          const slash = v.lastIndexOf("/")
          const provPart = slash >= 0 ? v.slice(0, slash) : "raccoon"
          const mPart = slash >= 0 ? v.slice(slash + 1) : v
          if (provPart === "raccoon" && mPart && !tickedSet.has(mPart)) {
            node[k] = "raccoon/" + fallbackModel
            classifierFixes++
          }
        }
        walk(v)
      }
    }
    walk(doc)
    const groups = Array.isArray(doc.groups) ? doc.groups
      : (doc.providers && Array.isArray(doc.providers.groups) ? doc.providers.groups : null)
    const scanGroups = (arr) => {
      if (!Array.isArray(arr)) return
      for (const g of arr) {
        if (!g || !Array.isArray(g.members)) continue
        if (!g.members.some(m => typeof m === "string" && m.startsWith("raccoon/"))) continue
        const filtered = g.members.filter(m => {
          if (typeof m !== "string" || !m.startsWith("raccoon/")) return true
          return tickedSet.has(m.slice("raccoon/".length))
        })
        if (filtered.length >= 1 && filtered.length !== g.members.length) {
          g.members = filtered
          groupFixes++
        }
      }
    }
    scanGroups(doc.groups)
    for (const p of provs) scanGroups(p && p.groups)
    if (doc.routing && typeof doc.routing === "object") {
      scanGroups(doc.routing.groups)
    }
    if (classifierFixes === 0 && groupFixes === 0) {
      globalThis.__modelAdaptLastMtime = st.mtimeMs
      globalThis.__modelAdaptLastRun = Date.now()
      return { ok: true, changed: 0, fallbackModel }
    }
    const stNow = __fsA.statSync(fp)
    if (!force && stNow.mtimeMs !== st.mtimeMs) return { ok: false, reason: "concurrent write detected; deferred" }
    const outTxt = JSON.stringify(doc, null, 2) + (raw.endsWith("\n") ? "\n" : "")
    const bak = fp + ".bak-adaptive-model-sync"
    if (!__fsA.existsSync(bak)) { try { __fsA.copyFileSync(fp, bak) } catch {} }
    const tmp = fp + ".tmp-adapt-" + process.pid
    __fsA.writeFileSync(tmp, outTxt, "utf8")
    try { __fsA.renameSync(tmp, fp) } catch { __fsA.writeFileSync(fp, outTxt, "utf8"); try { __fsA.unlinkSync(tmp) } catch {} }
    globalThis.__modelAdaptLastMtime = 0
    globalThis.__modelAdaptLastRun = Date.now()
    return { ok: true, changed: classifierFixes + groupFixes, classifierFixes, groupFixes, fallbackModel }
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) }
  }
}

function __learnMaxTokensCatalog(models, listedSet = null) {
  try {
    const list = Array.isArray(models) ? models : []
    const lset = listedSet || (typeof outputsNamed !== "undefined" ? outputsNamed : null)
    const learned = {}
    for (const m of list) {
      if (!m || !m.id) continue
      const out = Number(m.output)
      const named = lset ? lset.has(m) : Number.isFinite(out) && out > 64000
      if (named && Number.isFinite(out) && out >= 256) learned[String(m.id)] = Math.floor(out)
    }
    if (!Object.keys(learned).length) return false
    const __fsL = process.getBuiltinModule ? process.getBuiltinModule("node:fs") : null
    if (!__fsL) return false
    const cfgDir = process.env.MAGPIE_CONFIG_DIR || (__rSrHome() + "/.config/magpie")
    const fp = cfgDir + "/raccoon-max-tokens.json"
    let existing = {}
    try { existing = JSON.parse(__fsL.readFileSync(fp, "utf8")) || {} } catch {}
    const merged = Object.assign({}, learned, existing)
    let changed = false
    for (const k of Object.keys(learned)) { if (existing[k] === undefined) changed = true }
    if (!changed) return true
    const tmp = fp + ".tmp-mt-" + process.pid
    __fsL.writeFileSync(tmp, JSON.stringify(merged, null, 2), "utf8")
    __fsL.renameSync(tmp, fp)
    globalThis.__rSrMtCacheAt = 0
    return true
  } catch { return false }
}
Object.assign(_internal, { __adaptiveSyncTickedModels, __learnMaxTokensCatalog })

Object.assign(_internal, {
  v347: { fetchDirect: __v347FetchDirect, fetchProxied: __v347FetchProxied, fetchAuto: __v347FetchAuto, updateAuthSlots: __v347UpdateAuthSlots, bizCode: __v347BizCode, isRefreshExpired: __v347IsRefreshExpired, ensureIamConfirm: __v347EnsureIamConfirm, isIamToken: __v347IsIamToken, runUnderRenewLock: __v347RunUnderRenewLock, findFreshOnDisk: __v347FindFreshOnDisk },
  mobileTask: { tick: __mtMobileTaskTick, runOne: __mtRunOneAccount, readState: __mtReadState /* raccoon mobile_login human-paced newcomer task v1 (local patch) */ },
  v345: {
    currentAuth, renewToken, saveRenewed,
    marker: "raccoon antirisk v3.4.5 round2 seal (local patch)",
    callRefreshApi,
    officialControlHeaders,
    cleanCtrlHeaders: __rSrCleanCtrlFetchHeadersV34,
    claimDesktopOnboardingGrant,
    performCheckIn,
    manualSignIn,
    allBills,
    grantBillsToday,
    isCheckinGrantBill,
    callerInfo: __rSrCallerInfoV2,
    renewForEntry: __rSrOfficialRenewForEntryV34,
    poolChat: __rSrChat,
    upstreamOnce: __rSrUpstream,
    state: __rSrSt,
    readHealth: __rSrReadHealth,
    healthFile: __rSrHealthFile,
    releaseEntry: __rSrRelease,
    acquireEntry: __rSrAcquire,
    inflightMap: __inflightOpV342,
    seedCatalogFor: (rec, models) => {
      try {
        const base = llmBase()
        const uid = String(rec?.uid || __rSrJwtSubV38(rec?.access || "") || "")
        const keys = new Set([uid, rec?.uid, rec?.accountId, accountKeyOf(rec)].filter(Boolean).map(String))
        for (const k of keys) catalogs.set(base + "\n" + k, { models, at: Date.now() })
        return [...keys]
      } catch { return [] }
    },
  }
})


// raccoon seed expiry-ms & reopen-reseed & visitor-filter v2 (local patch)
