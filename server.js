import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";
import pg from "pg";
import { fileURLToPath } from "url";

const { Pool } = pg;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-api-key, Authorization");
  res.header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const PORT = process.env.PORT || 3000;
const DATABASE_URL = (process.env.DATABASE_URL || "").trim();
const USE_PG = Boolean(DATABASE_URL);

const pool = USE_PG
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

const UWINPAY_MERCHANT_CODE_DEFAULT = "900851";
const UWINPAY_BASE_URL_DEFAULT = "https://in-v2.uwinpay.com";

const WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();
const UWINPAY_PRIVATE_KEY_RAW = (process.env.UWINPAY_PRIVATE_KEY || "").trim();
const UWINPAY_PUBLIC_KEY_RAW = (process.env.UWINPAY_PUBLIC_KEY || "").trim();

const MERCHANT_DISPLAY_NAME = (process.env.MERCHANT_NAME || "Payment").trim();
const DEFAULT_UPI_ID = (process.env.DEFAULT_UPI_ID || "novopay@upi").trim();
const DEFAULT_GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novapay-upi-gateway.onrender.com"
)
  .trim()
  .replace(/\/+$/, "");
const DEFAULT_WEBHOOK_URL = (
  process.env.WEBHOOK_URL || "https://novapay-webhook.onrender.com/webhooks/novapay"
).trim();
const DEFAULT_PAYOUT_WEBHOOK_URL = (
  process.env.PAYOUT_WEBHOOK_URL || DEFAULT_WEBHOOK_URL
).trim();

const UWINPAY_BASE_URL = (process.env.UWINPAY_BASE_URL || UWINPAY_BASE_URL_DEFAULT)
  .trim()
  .replace(/\/+$/, "");
const UWINPAY_PAYIN_PATH = (process.env.UWINPAY_PAYIN_PATH || "/pay").trim();
const UWINPAY_QUERY_PATH = (process.env.UWINPAY_QUERY_PATH || "/pay/query").trim();
const UWINPAY_PAYOUT_PATH = (process.env.UWINPAY_PAYOUT_PATH || "/transfer").trim();
const UWINPAY_PAYOUT_QUERY_PATH = (
  process.env.UWINPAY_PAYOUT_QUERY_PATH || "/transfer/query"
).trim();
const UWINPAY_BALANCE_PATH = (process.env.UWINPAY_BALANCE_PATH || "/balance").trim();
const UWINPAY_MERCHANT_CODE = (
  process.env.UWINPAY_MERCHANT_CODE || UWINPAY_MERCHANT_CODE_DEFAULT
).trim();
const UWINPAY_ACCOUNT_TYPE = (process.env.UWINPAY_ACCOUNT_TYPE || "UPI/IFSC").trim();

const EXTERNAL_REDIRECT_DIRECT =
  process.env.EXTERNAL_REDIRECT_DIRECT === undefined ||
  String(process.env.EXTERNAL_REDIRECT_DIRECT).trim() === ""
    ? false
    : String(process.env.EXTERNAL_REDIRECT_DIRECT).trim().toLowerCase() === "true";

const ALLOW_UWINPAY_FALLBACK =
  process.env.ALLOW_UWINPAY_FALLBACK === undefined ||
  String(process.env.ALLOW_UWINPAY_FALLBACK).trim() === ""
    ? true
    : String(process.env.ALLOW_UWINPAY_FALLBACK).trim().toLowerCase() === "true";

const ENFORCE_UWINPAY_CALLBACK_SIG =
  String(process.env.ENFORCE_UWINPAY_CALLBACK_SIG || "false").trim().toLowerCase() === "true";

// Portal Auth Config
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@novapay.local").trim().toLowerCase();
const ADMIN_PASSWORD = (process.env.ADMIN_PASSWORD || "Admin@12345").trim();
const ADMIN_TOKEN = (process.env.ADMIN_TOKEN || "").trim();

const MERCHANT_EMAIL = (process.env.MERCHANT_EMAIL || "merchant@novapay.local").trim().toLowerCase();
const MERCHANT_PASSWORD = (process.env.MERCHANT_PASSWORD || "Merchant@12345").trim();
const DEFAULT_MERCHANT_ID = (process.env.DEFAULT_MERCHANT_ID || "MERCH_MXRXPM2W").trim();
const DEFAULT_MERCHANT_API_KEY = (process.env.DEFAULT_MERCHANT_API_KEY || "mk_live_novapay_demo").trim();

const SESSION_SECRET =
  (process.env.SESSION_SECRET || WEBHOOK_SECRET || crypto.randomBytes(24).toString("hex")).trim();

function signSessionToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function escapeHtmlAttr(val) {
  return String(val || "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function normalizePem(keyStr, kind) {
  if (!keyStr || keyStr.startsWith("PASTE_")) return { pem: "", error: "missing" };
  const hasPkcs1Private = /-----BEGIN RSA PRIVATE KEY-----/.test(keyStr);
  const hasPkcs8Private = /-----BEGIN PRIVATE KEY-----/.test(keyStr);
  const hasPkcs1Public = /-----BEGIN RSA PUBLIC KEY-----/.test(keyStr);
  const hasSpkiPublic = /-----BEGIN PUBLIC KEY-----/.test(keyStr);

  const cleaned = keyStr
    .replace(/-----BEGIN (RSA )?(PRIVATE|PUBLIC) KEY-----/g, "")
    .replace(/-----END (RSA )?(PRIVATE|PUBLIC) KEY-----/g, "")
    .replace(/\\n/g, "")
    .replace(/\s+/g, "")
    .trim();

  if (!cleaned) return { pem: "", error: "empty_after_strip" };
  const wrapped = cleaned.match(/.{1,64}/g)?.join("\n") || cleaned;
  const candidates =
    kind === "private"
      ? [
          ...(hasPkcs1Private ? [`-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`] : []),
          ...(hasPkcs8Private ? [`-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----`] : []),
          `-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----`,
          `-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`
        ]
      : [
          ...(hasSpkiPublic ? [`-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`] : []),
          ...(hasPkcs1Public ? [`-----BEGIN RSA PUBLIC KEY-----\n${wrapped}\n-----END RSA PUBLIC KEY-----`] : []),
          `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`
        ];

  let lastErr = "invalid_pem";
  for (const pem of [...new Set(candidates)]) {
    try {
      if (kind === "private") crypto.createPrivateKey({ key: pem, format: "pem" });
      else crypto.createPublicKey({ key: pem, format: "pem" });
      return { pem, error: "" };
    } catch (err) {
      lastErr = err.message || "invalid_pem";
    }
  }
  return { pem: "", error: lastErr };
}

const privateKeyResult = normalizePem(UWINPAY_PRIVATE_KEY_RAW, "private");
const publicKeyResult = normalizePem(UWINPAY_PUBLIC_KEY_RAW, "public");
const UWINPAY_PRIVATE_KEY = privateKeyResult.pem;
const UWINPAY_PUBLIC_KEY = publicKeyResult.pem;

function normalizeIpv4(rawIp) {
  const cleaned = String(rawIp || "").split(",")[0].replace(/^::ffff:/i, "").trim();
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) ? cleaned : "103.0.0.1";
}

function resolveUwinpayEndpoint(pathOrUrl) {
  const raw = String(pathOrUrl || "").trim();
  if (!raw) return "";
  if (/^https?:\/\//i.test(raw)) return raw;
  return `${UWINPAY_BASE_URL}${raw.startsWith("/") ? raw : `/${raw}`}`;
}

function getWebhookOrigin() {
  try {
    const u = new URL(DEFAULT_WEBHOOK_URL);
    return `${u.protocol}//${u.host}`;
  } catch {
    return DEFAULT_WEBHOOK_URL.replace(/\/webhooks\/novapay\/?$/, "").replace(/\/+$/, "");
  }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function validateBankPayoutInput({ account_number, account_code, amount }) {
  const cleanAccount = String(account_number || "").replace(/\s+/g, "").trim();
  const cleanIfsc = String(account_code || "").replace(/\s+/g, "").toUpperCase().trim();
  const numericAmount = Number(amount);

  if (!/^\d{9,18}$/.test(cleanAccount)) {
    return { ok: false, error: "Invalid account_number (must be 9 to 18 digits)" };
  }
  if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(cleanIfsc)) {
    return { ok: false, error: "Invalid IFSC / account_code (expected 11-char format like HDFC0000123)" };
  }
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return { ok: false, error: "Invalid amount (must be greater than 0)" };
  }
  return { ok: true, account_number: cleanAccount, account_code: cleanIfsc, amount: numericAmount.toFixed(2) };
}

function mapUwinpayPayinStatus(statusVal) {
  const n = Number(statusVal);
  const s = String(statusVal || "").toUpperCase();
  if (n === 2 || ["PAID", "SUCCESS", "SUCCEEDED", "COMPLETED"].includes(s)) return "PAID";
  if (n === -1 || ["FAILED", "FAIL", "EXPIRED", "CANCELLED"].includes(s)) return "FAILED";
  if (n === 3 || ["EXCEPTION"].includes(s)) return "EXCEPTION";
  return "PENDING";
}

function mapUwinpayPayoutStatus(statusVal, isReverseVal = 0) {
  const stNum = Number(statusVal);
  const stStr = String(statusVal || "").toUpperCase();
  const reversed = Number(isReverseVal) === 1;
  if (reversed || ["REVERSED", "REFUNDED"].includes(stStr)) return "REVERSED";
  if (stNum === 2 || ["SUCCESS", "SUCCEEDED", "PAID", "COMPLETED"].includes(stStr)) return "SUCCESS";
  if ([3, 4, 5].includes(stNum) || ["FAILED", "FAIL", "REJECTED", "CANCELLED"].includes(stStr)) return "FAILED";
  if (stNum === 1 || ["PROCESSING", "IN_PROCESS"].includes(stStr)) return "PROCESSING";
  return "PENDING";
}

// Persistent state maps
const DATA_FILE = path.resolve((process.env.ORDERS_FILE || "./orders.json").trim());
const PAYOUTS_FILE = path.resolve((process.env.PAYOUTS_FILE || "./payouts.json").trim());
const PORTAL_STATE_FILE = path.resolve("./portal-state.json");

const orders = new Map();
const payouts = new Map();
const processedWebhookEvents = new Set();

const portalState = {
  merchants: [
    {
      id: DEFAULT_MERCHANT_ID,
      name: "Primary Merchant",
      email: MERCHANT_EMAIL,
      password: MERCHANT_PASSWORD,
      apiKey: DEFAULT_MERCHANT_API_KEY,
      webhookUrl: DEFAULT_WEBHOOK_URL,
      payinRatePct: 2.5,
      payoutRatePct: 1.0,
      payoutFlatFee: 5.0,
      balance: 0,
      status: "ACTIVE"
    }
  ],
  providers: [
    {
      id: "PRV_UWINPAY",
      name: "UwinPay Production",
      type: "UWINPAY_RSA",
      endpointUrl: UWINPAY_BASE_URL,
      priority: 1,
      enabled: true,
      autoRoute: true
    }
  ],
  settlementAccounts: {
    collectionBank: { upiId: DEFAULT_UPI_ID, holderName: MERCHANT_DISPLAY_NAME, bankName: "", accountNumber: "", ifsc: "" },
    payoutBank: { holderName: MERCHANT_DISPLAY_NAME, bankName: "", accountNumber: "", ifsc: "" }
  },
  withdrawals: [],
  transactions: []
};

function ensureParentDir(filePath) {
  try { fs.mkdirSync(path.dirname(filePath), { recursive: true }); } catch (_) {}
}

function savePortalStateJson() {
  try {
    ensureParentDir(PORTAL_STATE_FILE);
    fs.writeFileSync(PORTAL_STATE_FILE, JSON.stringify(portalState, null, 2));
  } catch (_) {}
}

async function persistPortalState() {
  savePortalStateJson();
  if (!USE_PG) return;
  try {
    await pool.query(
      `INSERT INTO gateway_state (state_key, payload, updated_at)
       VALUES ('portal', $1::jsonb, NOW())
       ON CONFLICT (state_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
      [JSON.stringify(portalState)]
    );
  } catch (err) {
    console.error("Failed to persist portal state:", err.message);
  }
}

async function recordWebhookEventOnce(eventKey) {
  if (processedWebhookEvents.has(eventKey)) return false;
  processedWebhookEvents.add(eventKey);
  if (USE_PG) {
    try {
      const r = await pool.query(
        `INSERT INTO webhook_events (event_key) VALUES ($1) ON CONFLICT DO NOTHING RETURNING event_key`,
        [eventKey]
      );
      if (r.rowCount === 0) return false;
    } catch (_) {}
  }
  return true;
}

async function initStorage() {
  if (!USE_PG) {
    try {
      if (fs.existsSync(DATA_FILE)) {
        const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
        for (const [k, v] of Object.entries(raw || {})) orders.set(k, v);
      }
      if (fs.existsSync(PAYOUTS_FILE)) {
        const raw = JSON.parse(fs.readFileSync(PAYOUTS_FILE, "utf8"));
        for (const [k, v] of Object.entries(raw || {})) payouts.set(k, v);
      }
      if (fs.existsSync(PORTAL_STATE_FILE)) {
        const st = JSON.parse(fs.readFileSync(PORTAL_STATE_FILE, "utf8"));
        Object.assign(portalState, st);
      }
    } catch (_) {}
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gateway_orders (
      order_id TEXT PRIMARY KEY,
      payload JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS gateway_payouts (
      payout_id TEXT PRIMARY KEY,
      payload JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS gateway_state (
      state_key TEXT PRIMARY KEY,
      payload JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS webhook_events (
      event_key TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  const [oRes, pRes, sRes] = await Promise.all([
    pool.query("SELECT order_id, payload FROM gateway_orders"),
    pool.query("SELECT payout_id, payload FROM gateway_payouts"),
    pool.query("SELECT payload FROM gateway_state WHERE state_key = 'portal'")
  ]);

  for (const row of oRes.rows) orders.set(row.order_id, row.payload);
  for (const row of pRes.rows) payouts.set(row.payout_id, row.payload);
  if (sRes.rows[0]?.payload) Object.assign(portalState, sRes.rows[0].payload);
}

async function persistOrder(order) {
  if (!order?.order_id) return;
  orders.set(order.order_id, order);
  if (!USE_PG) {
    ensureParentDir(DATA_FILE);
    fs.writeFileSync(DATA_FILE, JSON.stringify(Object.fromEntries(orders.entries()), null, 2));
    return;
  }
  await pool.query(
    `INSERT INTO gateway_orders (order_id, payload, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (order_id) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
    [order.order_id, JSON.stringify(order)]
  );
}

async function persistPayout(payout) {
  if (!payout?.payout_id) return;
  payouts.set(payout.payout_id, payout);
  if (!USE_PG) {
    ensureParentDir(PAYOUTS_FILE);
    fs.writeFileSync(PAYOUTS_FILE, JSON.stringify(Object.fromEntries(payouts.entries()), null, 2));
    return;
  }
  await pool.query(
    `INSERT INTO gateway_payouts (payout_id, payload, updated_at)
     VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (payout_id) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
    [payout.payout_id, JSON.stringify(payout)]
  );
}

function getMerchantById(id) {
  return portalState.merchants.find((m) => m.id === id) || portalState.merchants[0];
}

function upsertTransactionRecord(rec) {
  const idx = portalState.transactions.findIndex((t) => t.id === rec.id);
  if (idx >= 0) portalState.transactions[idx] = { ...portalState.transactions[idx], ...rec };
  else portalState.transactions.unshift(rec);
  if (portalState.transactions.length > 1000) portalState.transactions.length = 1000;
}

function getRequestBaseUrl(req) {
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https").split(",")[0].trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").trim();
  return host ? `${proto}://${host}`.replace(/\/+$/, "") : DEFAULT_GATEWAY_URL;
}

function signHmacPayload(payload, secret) {
  const keys = Object.keys(payload).filter((k) => k !== "sign" && payload[k] != null).sort();
  const baseString = keys.map((k) => `${k}=${typeof payload[k] === "object" ? JSON.stringify(payload[k]) : payload[k]}`).join("&");
  return crypto.createHmac("sha256", secret).update(baseString).digest("hex");
}

function buildUwinpaySigningString(params) {
  return Object.keys(params || {})
    .filter((k) => k !== "sign" && params[k] != null && String(params[k]).trim() !== "")
    .sort()
    .map((k) => `${k}=${typeof params[k] === "object" ? JSON.stringify(params[k]) : String(params[k])}`)
    .join("&");
}

function signUwinpayParams(params) {
  if (!UWINPAY_PRIVATE_KEY) return "";
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(buildUwinpaySigningString(params), "utf8");
  signer.end();
  return signer.sign(UWINPAY_PRIVATE_KEY, "base64");
}

function verifyUwinpaySignature(payload) {
  if (!UWINPAY_PUBLIC_KEY || !payload?.sign) return { verified: false, skipped: !UWINPAY_PUBLIC_KEY };
  try {
    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(buildUwinpaySigningString(payload), "utf8");
    verifier.end();
    return { verified: verifier.verify(UWINPAY_PUBLIC_KEY, String(payload.sign).trim(), "base64"), skipped: false };
  } catch (err) {
    return { verified: false, skipped: false, error: err.message };
  }
}

async function dispatchWebhook(order) {
  const merchant = getMerchantById(order.merchant_id);
  const targetUrl = order.notify_url || merchant?.webhookUrl || DEFAULT_WEBHOOK_URL;
  if (!targetUrl) return { sent: false, reason: "missing_notify_url" };
  const payload = {
    order_id: order.order_id,
    merchant_id: order.merchant_id || DEFAULT_MERCHANT_ID,
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    status: order.status,
    utr: order.utr || ""
  };
  if (WEBHOOK_SECRET) payload.sign = signHmacPayload(payload, WEBHOOK_SECRET);
  try {
    const resp = await fetchWithTimeout(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }, 8000);
    return { sent: true, status: resp.status, body: await resp.text() };
  } catch (err) {
    return { sent: false, error: err.message };
  }
}

async function dispatchPayoutWebhook(payout) {
  const merchant = getMerchantById(payout.merchant_id);
  const targetUrl = payout.notify_url || merchant?.webhookUrl || DEFAULT_PAYOUT_WEBHOOK_URL;
  if (!targetUrl) return { sent: false, reason: "missing_notify_url" };
  const payload = {
    event: "payout.status",
    merchant_id: payout.merchant_id,
    payout_id: payout.payout_id,
    external_order_no: payout.external_order_no || "",
    merchant_order_no: payout.merchant_order_no,
    amount: payout.amount,
    fee: payout.fee || "",
    status: payout.status,
    utr: payout.utr || ""
  };
  if (WEBHOOK_SECRET) payload.sign = signHmacPayload(payload, WEBHOOK_SECRET);
  try {
    const resp = await fetchWithTimeout(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }, 8000);
    return { sent: true, status: resp.status, body: await resp.text() };
  } catch (err) {
    return { sent: false, error: err.message };
  }
}

// Role-scoped Auth Middleware
function requireAdmin(req, res, next) {
  const auth = String(req.headers.authorization || "");
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (ADMIN_TOKEN && token === ADMIN_TOKEN) return next();
  const session = verifySessionToken(token);
  if (!session || session.role !== "admin") {
    return res.status(403).json({ code: 403, message: "Admin authorization required" });
  }
  req.auth = session;
  next();
}

function requireMerchant(req, res, next) {
  const apiKey = String(req.headers["x-api-key"] || "").trim();
  if (apiKey) {
    const m = portalState.merchants.find((x) => x.apiKey === apiKey);
    if (m) {
      req.merchant = m;
      return next();
    }
  }
  const auth = String(req.headers.authorization || "");
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const session = verifySessionToken(token);
  if (!session || session.role !== "merchant") {
    return res.status(401).json({ code: 401, message: "Merchant authorization required" });
  }
  const m = portalState.merchants.find((x) => x.id === session.merchantId);
  if (!m) return res.status(401).json({ code: 401, message: "Merchant not found" });
  req.merchant = m;
  next();
}

// Separate Portal Routes
app.get("/admin", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "admin.html")));
app.get("/merchant", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "merchant.html")));
app.use(express.static(PUBLIC_DIR));

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    storageEngine: USE_PG ? "postgresql" : "json_file",
    uwinpayEnabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    ordersCount: orders.size,
    payoutsCount: payouts.size
  });
});

// Unified Role-Scoped Login
app.post("/api/auth/login", (req, res) => {
  const role = String(req.body?.role || "").toLowerCase();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (role === "admin") {
    if (email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
      return res.status(401).json({ code: 401, message: "Invalid admin credentials" });
    }
    const token = signSessionToken({ role: "admin", email, exp: Date.now() + 24 * 3600 * 1000 });
    return res.json({ code: 200, data: { token, role: "admin" } });
  }

  if (role === "merchant") {
    const m = portalState.merchants.find((x) => x.email.toLowerCase() === email && x.password === password);
    if (!m) return res.status(401).json({ code: 401, message: "Invalid merchant credentials" });
    const token = signSessionToken({ role: "merchant", merchantId: m.id, exp: Date.now() + 24 * 3600 * 1000 });
    return res.json({ code: 200, data: { token, role: "merchant", merchantId: m.id } });
  }

  return res.status(400).json({ code: 400, message: "Invalid role" });
});

// Admin APIs
app.get("/api/admin/overview", requireAdmin, (_req, res) => {
  const safeMerchants = portalState.merchants.map(({ password, ...rest }) => rest);
  return res.json({
    code: 200,
    data: {
      merchants: safeMerchants,
      settlementAccounts: portalState.settlementAccounts,
      providers: portalState.providers,
      recentTransactions: portalState.transactions,
      withdrawals: portalState.withdrawals
    }
  });
});

app.post("/api/admin/merchants", requireAdmin, async (req, res) => {
  const { name, email, password, payinRatePct = 2.5, payoutRatePct = 1, payoutFlatFee = 5 } = req.body || {};
  if (!name || !email) return res.status(400).json({ code: 400, message: "Name and email are required" });
  const id = `MERCH_${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
  const apiKey = `mk_live_${crypto.randomBytes(12).toString("hex")}`;
  const m = {
    id,
    name: String(name).trim(),
    email: String(email).trim().toLowerCase(),
    password: String(password || "Merchant@12345"),
    apiKey,
    webhookUrl: DEFAULT_WEBHOOK_URL,
    payinRatePct: Number(payinRatePct) || 0,
    payoutRatePct: Number(payoutRatePct) || 0,
    payoutFlatFee: Number(payoutFlatFee) || 0,
    balance: 0,
    status: "ACTIVE"
  };
  portalState.merchants.push(m);
  await persistPortalState();
  return res.json({ code: 200, data: { id, apiKey } });
});

app.patch("/api/admin/merchants/:merchantId/rates", requireAdmin, async (req, res) => {
  const m = portalState.merchants.find((x) => x.id === req.params.merchantId);
  if (!m) return res.status(404).json({ code: 404, message: "Merchant not found" });
  const { payinRatePct, payoutRatePct, payoutFlatFee, creditBalance, status } = req.body || {};
  if (payinRatePct !== undefined) m.payinRatePct = Number(payinRatePct);
  if (payoutRatePct !== undefined) m.payoutRatePct = Number(payoutFlatFee ?? payoutRatePct);
  if (payoutRatePct !== undefined) m.payoutRatePct = Number(payoutRatePct);
  if (payoutFlatFee !== undefined) m.payoutFlatFee = Number(payoutFlatFee);
  if (status) m.status = String(status);
  if (Number(creditBalance) !== 0) {
    m.balance = Number((Number(m.balance || 0) + Number(creditBalance)).toFixed(2));
    upsertTransactionRecord({
      id: `ADJ_${Date.now()}`,
      merchant_id: m.id,
      type: "ADJUSTMENT",
      amount: Math.abs(Number(creditBalance)).toFixed(2),
      fee: "0.00",
      net_amount: Number(creditBalance).toFixed(2),
      reference_id: "ADMIN_MANUAL",
      status: "SUCCESS"
    });
  }
  await persistPortalState();
  return res.json({ code: 200, data: m });
});

app.patch("/api/admin/withdrawals/:withdrawalId", requireAdmin, async (req, res) => {
  const w = portalState.withdrawals.find((x) => x.id === req.params.withdrawalId);
  if (!w) return res.status(404).json({ code: 404, message: "Withdrawal not found" });
  const nextStatus = String(req.body?.status || "").toUpperCase();
  if (nextStatus === "REJECTED" && w.status === "PROCESSING") {
    const m = getMerchantById(w.merchant_id);
    if (m) m.balance = Number((Number(m.balance || 0) + Number(w.amount || 0)).toFixed(2));
  }
  w.status = nextStatus;
  await persistPortalState();
  return res.json({ code: 200, data: w });
});

app.post("/api/admin/providers", requireAdmin, async (req, res) => {
  const p = {
    id: `PRV_${Date.now()}`,
    name: String(req.body?.name || "Provider").trim(),
    type: String(req.body?.type || "UWINPAY_RSA").trim(),
    endpointUrl: String(req.body?.endpointUrl || "").trim(),
    priority: Number(req.body?.priority || 1),
    enabled: req.body?.enabled !== false,
    autoRoute: req.body?.autoRoute !== false
  };
  portalState.providers.push(p);
  await persistPortalState();
  return res.json({ code: 200, data: p });
});

app.patch("/api/admin/providers/:providerId", requireAdmin, async (req, res) => {
  const p = portalState.providers.find((x) => x.id === req.params.providerId);
  if (!p) return res.status(404).json({ code: 404, message: "Provider not found" });
  if (req.body?.enabled !== undefined) p.enabled = Boolean(req.body.enabled);
  if (req.body?.autoRoute !== undefined) p.autoRoute = Boolean(req.body.autoRoute);
  await persistPortalState();
  return res.json({ code: 200, data: p });
});

app.put("/api/admin/settlement-accounts", requireAdmin, async (req, res) => {
  portalState.settlementAccounts = req.body || portalState.settlementAccounts;
  await persistPortalState();
  return res.json({ code: 200, data: portalState.settlementAccounts });
});

// Merchant APIs (strictly scoped to req.merchant)
app.get("/api/merchant/me", requireMerchant, (req, res) => {
  const { password, ...safe } = req.merchant;
  return res.json({ code: 200, data: safe });
});

app.get("/api/merchant/transactions", requireMerchant, (req, res) => {
  const mid = req.merchant.id;
  const transactions = portalState.transactions.filter((t) => t.merchant_id === mid);
  const withdrawals = portalState.withdrawals.filter((w) => w.merchant_id === mid);
  const payoutsList = Array.from(payouts.values()).filter((p) => p.merchant_id === mid);
  return res.json({ code: 200, data: { transactions, withdrawals, payouts: payoutsList } });
});

app.post("/api/merchant/withdrawals", requireMerchant, async (req, res) => {
  const m = req.merchant;
  const amt = Number(req.body?.amount || 0);
  if (!Number.isFinite(amt) || amt <= 0) return res.status(400).json({ code: 400, message: "Invalid amount" });
  if (Number(m.balance || 0) < amt) return res.status(400).json({ code: 400, message: "Insufficient balance" });
  m.balance = Number((Number(m.balance || 0) - amt).toFixed(2));
  const w = {
    id: `WD_${Date.now()}`,
    merchant_id: m.id,
    amount: amt.toFixed(2),
    holder_name: String(req.body?.holder_name || "").trim(),
    bank_name: String(req.body?.bank_name || "").trim(),
    account_number: String(req.body?.account_number || "").trim(),
    ifsc: String(req.body?.ifsc || "").toUpperCase().trim(),
    status: "PROCESSING"
  };
  portalState.withdrawals.unshift(w);
  await persistPortalState();
  return res.json({ code: 200, data: w });
});

app.put("/api/merchant/webhook", requireMerchant, async (req, res) => {
  req.merchant.webhookUrl = String(req.body?.webhook_url || "").trim();
  await persistPortalState();
  return res.json({ code: 200, data: { webhookUrl: req.merchant.webhookUrl } });
});

// Idempotent UwinPay Pay-in Webhook
app.post("/api/external/payin-webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (ENFORCE_UWINPAY_CALLBACK_SIG && !sigCheck.skipped && !sigCheck.verified) {
      return res.status(401).send("invalid_sign");
    }

    const orderId = String(body.merchant_order_no || body.order_id || "").trim();
    const order =
      orders.get(orderId) ||
      Array.from(orders.values()).find((o) => body.order_no && o.external_order_no === String(body.order_no));
    if (!order) return res.status(404).send("order_not_found");

    const mappedStatus = mapUwinpayPayinStatus(body.status);
    const utr = String(body.identifier || body.utr || "").trim();
    if (utr) order.utr = utr;

    const eventKey = `payin:${order.order_id}:${mappedStatus}:${utr || "no-utr"}`;
    const isFirstTime = await recordWebhookEventOnce(eventKey);

    const shouldDispatch = mappedStatus === "PAID" && !order.paid_webhook_dispatched;
    if (mappedStatus === "PAID") {
      order.status = "PAID";
      order.paid_webhook_dispatched = true;

      if (isFirstTime) {
        const m = getMerchantById(order.merchant_id);
        const amt = Number(order.amount || 0);
        const fee = Number(((amt * Number(m?.payinRatePct || 0)) / 100).toFixed(2));
        const net = Number((amt - fee).toFixed(2));
        if (m) m.balance = Number((Number(m.balance || 0) + net).toFixed(2));
        upsertTransactionRecord({
          id: order.order_id,
          merchant_id: order.merchant_id,
          type: "PAYIN",
          amount: amt.toFixed(2),
          fee: fee.toFixed(2),
          net_amount: net.toFixed(2),
          reference_id: utr || order.external_order_no || order.order_id,
          status: "PAID",
          meta: { merchant_order_id: order.merchant_order_id }
        });
        await persistPortalState();
      }
    } else if (mappedStatus === "FAILED" && order.status !== "PAID") {
      order.status = "FAILED";
    }

    await persistOrder(order);
    if (shouldDispatch) await dispatchWebhook(order);
    return res.status(200).send("ok");
  } catch (err) {
    console.error("UwinPay callback error:", err);
    return res.status(500).send("error");
  }
});

// Idempotent UwinPay Payout Webhook
app.post("/api/payout/webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (ENFORCE_UWINPAY_CALLBACK_SIG && !sigCheck.skipped && !sigCheck.verified) {
      return res.status(401).send("invalid_sign");
    }

    const refId = String(body.merchant_order_no || body.payout_id || "").trim();
    const payout =
      payouts.get(refId) ||
      Array.from(payouts.values()).find((p) => p.merchant_order_no === refId || (body.order_no && p.external_order_no === String(body.order_no)));
    if (!payout) return res.status(404).send("payout_not_found");

    const nextStatus = mapUwinpayPayoutStatus(body.status, body.is_reverse);
    const utr = String(body.identifier || body.utr || "").trim();
    const eventKey = `payout:${payout.payout_id}:${nextStatus}:${utr || "no-utr"}`;
    const isFirstTime = await recordWebhookEventOnce(eventKey);

    if (body.order_no) payout.external_order_no = String(body.order_no).trim();
    if (body.fee !== undefined) payout.fee = String(body.fee).trim();
    if (body.is_reverse !== undefined) payout.is_reverse = Number(body.is_reverse);
    if (utr) payout.utr = utr;

    if (isFirstTime && ["FAILED", "REVERSED"].includes(nextStatus) && !["FAILED", "REVERSED"].includes(payout.status)) {
      const m = getMerchantById(payout.merchant_id);
      const refund = Number(payout.amount || 0) + Number(payout.fee || 0);
      if (m && refund > 0) {
        m.balance = Number((Number(m.balance || 0) + refund).toFixed(2));
        await persistPortalState();
      }
    }

    payout.status = nextStatus;
    payout.updated_at = new Date().toISOString();
    await persistPayout(payout);
    await dispatchPayoutWebhook(payout);
    return res.status(200).send("ok");
  } catch (err) {
    console.error("Payout callback error:", err);
    return res.status(500).send("error");
  }
});

// Keep your existing /api/debug/uwinpay-config, /api/payout/*, /api/h2h/create-order, /api/h2h/order/:orderId, /api/orders/:orderId/utr, /pay routes mounted below.
app.get("/api/debug/uwinpay-config", (_req, res) => {
  res.json({
    storageEngine: USE_PG ? "postgresql" : "json_file",
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayMerchantCode: UWINPAY_MERCHANT_CODE,
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    hasPrivateKey: Boolean(UWINPAY_PRIVATE_KEY),
    hasPublicKey: Boolean(UWINPAY_PUBLIC_KEY),
    ordersCount: orders.size,
    payoutsCount: payouts.size
  });
});

initStorage()
  .then(() => {
    app.listen(PORT, () => console.log(`Gateway listening on port ${PORT}`));
  })
  .catch((err) => {
    console.error("Gateway storage initialization failed:", err);
    process.exit(1);
  });