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
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: true, limit: "5mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET,POST,PATCH,PUT,DELETE,OPTIONS");
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, x-api-key, x-admin-key, x-merchant-token, x-webhook-signature"
  );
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

// Single global HMAC-SHA256 Base64 signing key shared by all merchants
const WEBHOOK_SIGNING_KEY = (
  process.env.WEBHOOK_SIGNING_KEY ||
  process.env.WEBHOOK_SECRET ||
  ""
).trim();
const WEBHOOK_SECRET = WEBHOOK_SIGNING_KEY;

const SESSION_SECRET = (
  process.env.SESSION_SECRET ||
  process.env.MERCHANT_AUTH_SECRET ||
  crypto.randomBytes(24).toString("hex")
).trim();
const ADMIN_PASSKEY = (process.env.ADMIN_PASSKEY || "").trim();
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@novapay.local").trim().toLowerCase();
const ADMIN_PASSWORD = (process.env.ADMIN_PASSWORD || "Admin@12345").trim();

const UWINPAY_PRIVATE_KEY_RAW = (process.env.UWINPAY_PRIVATE_KEY || "").trim();
const UWINPAY_PUBLIC_KEY_RAW = (process.env.UWINPAY_PUBLIC_KEY || "").trim();

const MERCHANT_DISPLAY_NAME = (process.env.MERCHANT_NAME || "Payment").trim();
const DEFAULT_UPI_ID = (process.env.DEFAULT_UPI_ID || "novopay@upi").trim();
const DEFAULT_GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novapay-upi-gateway.onrender.com"
)
  .trim()
  .replace(/\/+$/, "");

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

const DIRECT_INTENT_REDIRECT =
  String(process.env.DIRECT_INTENT_REDIRECT || "false").trim().toLowerCase() === "true";

const SHOW_PAY_PAGE =
  process.env.SHOW_PAY_PAGE === undefined ||
  String(process.env.SHOW_PAY_PAGE).trim() === ""
    ? true
    : String(process.env.SHOW_PAY_PAGE).trim().toLowerCase() === "true";

const ALLOW_UWINPAY_FALLBACK =
  process.env.ALLOW_UWINPAY_FALLBACK === undefined ||
  String(process.env.ALLOW_UWINPAY_FALLBACK).trim() === ""
    ? false
    : String(process.env.ALLOW_UWINPAY_FALLBACK).trim().toLowerCase() === "true";

const ENFORCE_UWINPAY_CALLBACK_SIG =
  String(process.env.ENFORCE_UWINPAY_CALLBACK_SIG || "false").trim().toLowerCase() === "true";

function extractIntentAmount(deeplink, fallbackAmount) {
  const fallbackNum = Number(fallbackAmount);
  const fallbackStr =
    Number.isFinite(fallbackNum) && fallbackNum > 0 ? fallbackNum.toFixed(2) : "0.00";
  try {
    if (!deeplink) return fallbackStr;
    const parsed = new URL(String(deeplink).trim());
    const am = Number(parsed.searchParams.get("am"));
    if (Number.isFinite(am) && am > 0) return am.toFixed(2);
  } catch (_) {}
  return fallbackStr;
}

function hashPassword(plain) {
  return crypto.createHash("sha256").update(String(plain)).digest("hex");
}

function maskSecret(secret = "") {
  const s = String(secret || "").trim();
  if (!s) return "";
  return s.length <= 6 ? "••••••" : `••••${s.slice(-6)}`;
}

function escapeHtmlAttr(val) {
  return String(val || "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function isPlaceholderVpa(vpa) {
  const s = String(vpa || "").trim().toLowerCase();
  return !s || s === "novopay@upi" || s.startsWith("yourname@");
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
          ...(hasPkcs1Private
            ? [`-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`]
            : []),
          ...(hasPkcs8Private
            ? [`-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----`]
            : []),
          `-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----`,
          `-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`
        ]
      : [
          ...(hasSpkiPublic
            ? [`-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`]
            : []),
          ...(hasPkcs1Public
            ? [`-----BEGIN RSA PUBLIC KEY-----\n${wrapped}\n-----END RSA PUBLIC KEY-----`]
            : []),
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

function getRequestBaseUrl(req) {
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https")
    .split(",")[0]
    .trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").trim();
  return host ? `${proto}://${host}`.replace(/\/+$/, "") : DEFAULT_GATEWAY_URL;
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

function parseUwinpayExtra(rawExtra) {
  const result = { paytm: "", phonepe: "", gpay: "", upi: "", raw: "" };
  if (!rawExtra) return result;
  result.raw = typeof rawExtra === "string" ? rawExtra : JSON.stringify(rawExtra);
  let parsed = rawExtra;
  if (typeof rawExtra === "string") {
    try {
      parsed = JSON.parse(rawExtra);
    } catch {
      return result;
    }
  }
  if (!parsed || typeof parsed !== "object") return result;

  const pick = (keys) => {
    for (const k of keys) {
      const val = parsed[k];
      if (typeof val === "string" && val.trim()) return val.trim();
    }
    return "";
  };

  result.paytm = pick(["paytm", "paytm_deeplink", "paytmmp", "paytm_url"]);
  result.phonepe = pick(["phonepe", "phonepe_deeplink", "phonepe_url"]);
  result.gpay = pick(["gpay", "googlepay", "tez", "gpay_deeplink"]);
  result.upi = pick(["upi", "deeplink", "intent", "upi_intent", "upi_link"]);
  return result;
}

function createDefaultSlots() {
  return [
    {
      slot_id: "SLOT_1",
      label: "Option 1",
      type: "DYNAMIC_QR",
      upi_id: isPlaceholderVpa(DEFAULT_UPI_ID) ? "" : DEFAULT_UPI_ID,
      qr_url: "",
      active: !isPlaceholderVpa(DEFAULT_UPI_ID)
    },
    { slot_id: "SLOT_2", label: "Option 2", type: "INTENT_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_3", label: "Option 3", type: "DYNAMIC_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_4", label: "Option 4", type: "STATIC_QR", upi_id: "", qr_url: "", active: false },
    { slot_id: "SLOT_5", label: "Option 5", type: "DYNAMIC_QR", upi_id: "", qr_url: "", active: false }
  ];
}

function normalizeSlots(rawSlots) {
  const base = createDefaultSlots();
  if (!Array.isArray(rawSlots)) return base;
  return base.map((def, idx) => {
    const found = rawSlots.find((s) => s && s.slot_id === def.slot_id) || rawSlots[idx];
    if (!found) return def;
    const upi = String(found.upi_id || "").trim();
    const qrUrl = String(found.qr_url || "").trim();
    const type = ["DYNAMIC_QR", "INTENT_QR", "STATIC_QR"].includes(
      String(found.type || "").toUpperCase()
    )
      ? String(found.type).toUpperCase()
      : def.type;
    return {
      slot_id: def.slot_id,
      label: String(found.label || def.label).trim() || def.label,
      type,
      upi_id: upi,
      qr_url: qrUrl,
      active: Boolean(found.active) && Boolean(upi || qrUrl)
    };
  });
}

function createDefaultProviders() {
  return [
    {
      id: "PRV_UWINPAY",
      name: "UwinPay Live",
      type: "UWINPAY_RSA",
      endpointUrl: UWINPAY_BASE_URL,
      priority: 1,
      enabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
      autoRoute: true
    }
  ];
}

function createDefaultSettlementAccounts() {
  return {
    collectionBank: {
      upiId: isPlaceholderVpa(DEFAULT_UPI_ID) ? "" : DEFAULT_UPI_ID,
      holderName: MERCHANT_DISPLAY_NAME,
      bankName: "",
      accountNumber: "",
      ifsc: ""
    },
    payoutBank: {
      holderName: "",
      bankName: "",
      accountNumber: "",
      ifsc: ""
    }
  };
}

const defaultMerchant = {
  merchant_id: (process.env.DEFAULT_MERCHANT_ID || "MERCH_DEFAULT").trim(),
  name: "Primary Merchant",
  login_id: (process.env.DEFAULT_MERCHANT_USER || "merchant@novapay.local").trim().toLowerCase(),
  password_hash: hashPassword(process.env.DEFAULT_MERCHANT_PASS || "Merchant@12345"),
  api_key: (process.env.DEFAULT_MERCHANT_API_KEY || "mk_live_novapay_demo").trim(),
  webhook_secret: "",
  previous_webhook_secret: "",
  webhook_secret_rotated_at: "",
  callback_url: (process.env.MERCHANT_CALLBACK_URL || "").trim(),
  payment_mode: "ROTATE_ALL",
  fee_percent: 0,
  payout_fee_percent: 0,
  payout_flat_fee: 0,
  balance: 0,
  active: true,
  created_at: new Date().toISOString()
};

const DATA_FILE = path.resolve((process.env.ORDERS_FILE || "./orders.json").trim());
const PAYOUTS_FILE = path.resolve((process.env.PAYOUTS_FILE || "./payouts.json").trim());
const PORTAL_STATE_FILE = path.resolve((process.env.PORTAL_STATE_FILE || "./portal-state.json").trim());

const orders = new Map();
const payouts = new Map();
const creditedOrders = new Set();
const processedWebhookEvents = new Set();

const portalState = {
  usdtRate: Number(process.env.USDT_INR_RATE || 94),
  slotCursor: 0,
  paymentSlots: createDefaultSlots(),
  merchants: [defaultMerchant],
  withdrawals: [],
  providers: createDefaultProviders(),
  settlementAccounts: createDefaultSettlementAccounts(),
  webhookLogs: []
};

function ensureParentDir(filePath) {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  } catch (_) {}
}

function hydratePortalState(raw) {
  if (!raw || typeof raw !== "object") return;
  if (Number(raw.usdtRate) > 0) portalState.usdtRate = Number(raw.usdtRate);
  if (Number.isInteger(raw.slotCursor)) portalState.slotCursor = raw.slotCursor;
  portalState.paymentSlots = normalizeSlots(raw.paymentSlots);
  if (Array.isArray(raw.merchants) && raw.merchants.length > 0) {
    portalState.merchants = raw.merchants.map((m) => ({
      ...m,
      login_id: String(m.login_id || m.email || m.merchant_id || "").trim().toLowerCase(),
      password_hash: m.password_hash || hashPassword("Merchant@12345"),
      webhook_secret: "",
      previous_webhook_secret: "",
      webhook_secret_rotated_at: "",
      payment_mode: m.payment_mode || "ROTATE_ALL",
      fee_percent: Number(m.fee_percent || 0),
      payout_fee_percent: Number(m.payout_fee_percent || 0),
      payout_flat_fee: Number(m.payout_flat_fee || 0),
      balance: Number(m.balance || 0),
      active: m.active !== false
    }));
  }
  if (Array.isArray(raw.withdrawals)) portalState.withdrawals = raw.withdrawals;
  if (Array.isArray(raw.providers) && raw.providers.length > 0) {
    portalState.providers = raw.providers.map((p, idx) => ({
      id: p.id || `PRV_${idx + 1}`,
      name: String(p.name || "Provider").trim(),
      type: String(p.type || "UWINPAY_RSA").trim(),
      endpointUrl: String(p.endpointUrl || "").trim(),
      priority: Number(p.priority || idx + 1),
      enabled: Boolean(p.enabled),
      autoRoute: p.autoRoute !== false
    }));
  }
  if (raw.settlementAccounts && typeof raw.settlementAccounts === "object") {
    const def = createDefaultSettlementAccounts();
    portalState.settlementAccounts = {
      collectionBank: { ...def.collectionBank, ...(raw.settlementAccounts.collectionBank || {}) },
      payoutBank: { ...def.payoutBank, ...(raw.settlementAccounts.payoutBank || {}) }
    };
  }
  if (Array.isArray(raw.webhookLogs)) portalState.webhookLogs = raw.webhookLogs.slice(-300);
  if (Array.isArray(raw.creditedOrders)) {
    for (const id of raw.creditedOrders) creditedOrders.add(id);
  }
}

async function persistPortalState() {
  const payload = {
    ...portalState,
    creditedOrders: Array.from(creditedOrders)
  };
  if (!USE_PG) {
    ensureParentDir(PORTAL_STATE_FILE);
    fs.writeFileSync(PORTAL_STATE_FILE, JSON.stringify(payload, null, 2));
    return;
  }
  try {
    await pool.query(
      `INSERT INTO gateway_state (state_key, payload, updated_at)
       VALUES ('portal', $1::jsonb, NOW())
       ON CONFLICT (state_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
      [JSON.stringify(payload)]
    );
  } catch (err) {
    console.error("Failed to persist portal state:", err.message);
  }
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
        hydratePortalState(JSON.parse(fs.readFileSync(PORTAL_STATE_FILE, "utf8")));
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
  if (sRes.rows[0]?.payload) hydratePortalState(sRes.rows[0].payload);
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

function getMerchantById(id) {
  return (
    portalState.merchants.find((m) => m.merchant_id === id) ||
    portalState.merchants[0] ||
    defaultMerchant
  );
}

function toSafeMerchant(merchant) {
  const { password_hash, webhook_secret, previous_webhook_secret, ...safe } = merchant;
  return {
    ...safe,
    id: merchant.merchant_id,
    email: merchant.login_id,
    status: merchant.active === false ? "SUSPENDED" : "ACTIVE",
    payinRatePct: Number(merchant.fee_percent || 0),
    payoutRatePct: Number(merchant.payout_fee_percent || 0),
    payoutFlatFee: Number(merchant.payout_flat_fee || 0),
    has_signing_key: Boolean(WEBHOOK_SIGNING_KEY),
    signing_key_masked: maskSecret(WEBHOOK_SIGNING_KEY),
    has_webhook_secret: Boolean(WEBHOOK_SIGNING_KEY),
    webhook_secret_masked: maskSecret(WEBHOOK_SIGNING_KEY)
  };
}

function pickPaymentOptionForMerchant(merchantId, requestedSlotId = "") {
  const activeSlots = portalState.paymentSlots.filter((s) => s.active && (s.upi_id || s.qr_url));
  const merchant = portalState.merchants.find((m) => m.merchant_id === merchantId);
  const preferredSlot = String(
    requestedSlotId ||
      (merchant && merchant.payment_mode !== "ROTATE_ALL" ? merchant.payment_mode : "") ||
      ""
  ).trim();

  if (preferredSlot) {
    const explicit = activeSlots.find((s) => s.slot_id === preferredSlot);
    if (explicit) return { ...explicit, upi_id: explicit.upi_id || "" };
  }
  if (activeSlots.length > 0) {
    const chosen = activeSlots[portalState.slotCursor % activeSlots.length];
    portalState.slotCursor = (portalState.slotCursor + 1) % activeSlots.length;
    return { ...chosen, upi_id: chosen.upi_id || "" };
  }
  return {
    slot_id: "DEFAULT",
    label: "Default UPI",
    type: "DYNAMIC_QR",
    upi_id: isPlaceholderVpa(DEFAULT_UPI_ID) ? "" : DEFAULT_UPI_ID,
    qr_url: "",
    active: !isPlaceholderVpa(DEFAULT_UPI_ID)
  };
}

// Deterministic ASCII key sort; exclude `sign` and empty values
function buildBaseString(payload) {
  return Object.keys(payload || {})
    .filter((key) => {
      if (key === "sign") return false;
      const val = payload[key];
      if (val === undefined || val === null) return false;
      if (typeof val === "string" && val.trim() === "") return false;
      return true;
    })
    .sort()
    .map(
      (key) =>
        `${key}=${typeof payload[key] === "object" ? JSON.stringify(payload[key]) : payload[key]}`
    )
    .join("&");
}

// Outbound merchant webhooks use HMAC-SHA256 encoded as Base64
function signHmacPayload(payload, secret) {
  if (!secret) return "";
  return crypto.createHmac("sha256", secret).update(buildBaseString(payload)).digest("base64");
}

function signUwinpayParams(params) {
  if (!UWINPAY_PRIVATE_KEY) return "";
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(buildBaseString(params), "utf8");
  signer.end();
  return signer.sign(UWINPAY_PRIVATE_KEY, "base64");
}

function verifyUwinpaySignature(payload) {
  if (!UWINPAY_PUBLIC_KEY || !payload?.sign) {
    return { verified: false, skipped: !UWINPAY_PUBLIC_KEY };
  }
  try {
    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(buildBaseString(payload), "utf8");
    verifier.end();
    return {
      verified: verifier.verify(UWINPAY_PUBLIC_KEY, String(payload.sign).trim(), "base64"),
      skipped: false
    };
  } catch (err) {
    return { verified: false, skipped: false, error: err.message };
  }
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
  if (Number(isReverseVal) === 1 || ["REVERSED", "REFUNDED"].includes(stStr)) return "REVERSED";
  if (stNum === 2 || ["SUCCESS", "SUCCEEDED", "PAID", "COMPLETED"].includes(stStr)) return "SUCCESS";
  if ([3, 4, 5].includes(stNum) || ["FAILED", "FAIL", "REJECTED", "CANCELLED"].includes(stStr)) {
    return "FAILED";
  }
  if (stNum === 1 || ["PROCESSING", "IN_PROCESS"].includes(stStr)) return "PROCESSING";
  return "PENDING";
}

function validateBankPayoutInput({ account_number, account_code, amount }) {
  const cleanAccount = String(account_number || "").replace(/\s+/g, "").trim();
  const cleanIfsc = String(account_code || "").replace(/\s+/g, "").toUpperCase().trim();
  const numericAmount = Number(amount);
  if (!/^\d{9,18}$/.test(cleanAccount)) {
    return { ok: false, error: "Invalid account_number (must be 9 to 18 digits)" };
  }
  if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(cleanIfsc)) {
    return { ok: false, error: "Invalid IFSC / account_code" };
  }
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return { ok: false, error: "Invalid amount" };
  }
  return {
    ok: true,
    account_number: cleanAccount,
    account_code: cleanIfsc,
    amount: numericAmount.toFixed(2)
  };
}

function creditOrderIfPaid(order, merchant) {
  const amt = Number(order.amount || 0);
  if (order.status === "PAID" && !creditedOrders.has(order.order_id)) {
    creditedOrders.add(order.order_id);
    const feePct = Number(merchant?.fee_percent || 0);
    const feeAmount = Number(((amt * feePct) / 100).toFixed(2));
    const netCredit = Number(Math.max(0, amt - feeAmount).toFixed(2));
    order.credited = true;
    order.fee_amount = feeAmount;
    order.net_credited = netCredit;
    order.credited_at = new Date().toISOString();
    if (merchant) merchant.balance = Number((Number(merchant.balance || 0) + netCredit).toFixed(2));
    return { newlyCredited: true, feeAmount, netCredit };
  }
  order.credited = creditedOrders.has(order.order_id);
  return {
    newlyCredited: false,
    feeAmount: Number(order.fee_amount || 0),
    netCredit: Number(order.net_credited || 0)
  };
}

async function recordWebhookLog(entry) {
  portalState.webhookLogs.push({
    id: `LOG_${Date.now()}_${Math.floor(1000 + Math.random() * 9000)}`,
    timestamp: new Date().toISOString(),
    ...entry
  });
  if (portalState.webhookLogs.length > 300) {
    portalState.webhookLogs = portalState.webhookLogs.slice(-300);
  }
  await persistPortalState();
}

async function deliverMerchantCallbackWithRetry(merchant, order, maxAttempts = 3) {
  const targetUrl = order.notify_url || merchant?.callback_url || "";
  if (!targetUrl) return { forwarded: false, reason: "no_callback_url", attempts: [] };

  const secret = WEBHOOK_SIGNING_KEY;
  const eventId = `EVT_${order.order_id}_${order.status}`;
  const attempts = [];

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const started = Date.now();
    const payload = {
      event: order.status === "PAID" ? "order.paid" : "order.status",
      event_id: eventId,
      timestamp: new Date().toISOString(),
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      merchant_id: order.merchant_id,
      amount: Number(order.amount || 0).toFixed(2),
      status: order.status,
      utr: order.utr || ""
    };
    if (secret) payload.sign = signHmacPayload(payload, secret);

    try {
      const resp = await fetchWithTimeout(
        targetUrl,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-webhook-event-id": eventId,
            ...(payload.sign ? { "x-webhook-signature": payload.sign } : {})
          },
          body: JSON.stringify(payload)
        },
        8000
      );
      const text = await resp.text();
      const item = {
        attempt,
        ok: resp.ok,
        status: resp.status,
        latency_ms: Date.now() - started,
        body: text.slice(0, 300)
      };
      attempts.push(item);
      if (resp.ok) return { forwarded: true, event_id: eventId, ...item, attempts };
    } catch (err) {
      attempts.push({
        attempt,
        ok: false,
        status: 0,
        latency_ms: Date.now() - started,
        error: err.message
      });
    }
    if (attempt < maxAttempts) await new Promise((r) => setTimeout(r, attempt * 1500));
  }
  const last = attempts[attempts.length - 1] || {};
  return { forwarded: false, event_id: eventId, ...last, attempts };
}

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

function requireAdmin(req, res, next) {
  const passkey = String(req.headers["x-admin-key"] || "").trim();
  if (ADMIN_PASSKEY && passkey === ADMIN_PASSKEY) return next();
  const auth = String(req.headers.authorization || "");
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const session = verifySessionToken(token);
  if (session?.role === "admin") return next();
  return res.status(403).json({ ok: false, error: "Admin authorization required" });
}

function requireMerchant(req, res, next) {
  const token = String(req.headers["x-merchant-token"] || "").trim();
  const mid = verifySessionToken(token)?.merchantId;
  if (mid) {
    const m = portalState.merchants.find((x) => x.merchant_id === mid && x.active !== false);
    if (m) {
      req.merchant = m;
      return next();
    }
  }
  const apiKey = String(req.headers["x-api-key"] || "").trim();
  if (apiKey) {
    const m = portalState.merchants.find((x) => x.api_key === apiKey && x.active !== false);
    if (m) {
      req.merchant = m;
      return next();
    }
  }
  return res.status(401).json({ ok: false, error: "Merchant authorization required" });
}

async function createUwinpayOrder({
  orderId,
  amountStr,
  note,
  notifyUrl,
  returnUrl,
  payer = {},
  customerIp = ""
}) {
  const requestUrl = resolveUwinpayEndpoint(UWINPAY_PAYIN_PATH);
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error("Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY");
  }
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: orderId,
    account_type: UWINPAY_ACCOUNT_TYPE,
    name: String(payer.name || "Player").trim(),
    mobile: String(payer.mobile || "9999999999").trim(),
    email: String(payer.email || "player@novopay.local").trim(),
    amount: amountStr,
    notify_url: notifyUrl,
    page_url: returnUrl,
    order_time: Math.floor(Date.now() / 1000),
    description: String(note || `Order ${orderId}`).slice(0, 64),
    customer_ip: normalizeIpv4(customerIp)
  };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const resp = await fetchWithTimeout(
    requestUrl,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    12000
  );
  const data = await resp.json().catch(() => ({}));
  const codeNum = data?.code !== undefined ? Number(data.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0)) {
    throw new Error(data?.message || data?.msg || `UwinPay rejected request (${resp.status})`);
  }
  const d = data?.data || data || {};
  const paymentUrl = String(
    d?.pay_link || d?.payUrl || d?.pay_url || d?.checkout_url || d?.url || ""
  ).trim();
  const reference = String(d?.reference || "").trim();
  const extraParsed = parseUwinpayExtra(d?.extra);
  const upiDeeplink = /^upi:\/\//i.test(reference) ? reference : extraParsed.upi;

  if (!paymentUrl && !upiDeeplink) {
    throw new Error("UwinPay returned no payment URL or deeplink");
  }
  return {
    external_order_no: String(d?.order_no || d?.orderNo || orderId),
    external_amount: d?.amount !== undefined ? String(d.amount).trim() : "",
    payment_url: paymentUrl,
    reference,
    upi_deeplink: upiDeeplink,
    app_deeplinks: {
      paytm: extraParsed.paytm,
      phonepe: extraParsed.phonepe,
      gpay: extraParsed.gpay
    }
  };
}

async function queryUwinpayOrder(order) {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) return null;
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: order.order_id,
    ...(order.external_order_no ? { order_no: order.external_order_no } : {})
  };
  reqPayload.sign = signUwinpayParams(reqPayload);
  const resp = await fetchWithTimeout(
    resolveUwinpayEndpoint(UWINPAY_QUERY_PATH),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    8000
  );
  const data = await resp.json().catch(() => ({}));
  const codeNum = data?.code !== undefined ? Number(data.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0) || !data?.data) {
    return null;
  }
  return data.data;
}

async function initiateUwinpayPayout(payout, baseUrl) {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error("Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY");
  }
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: payout.merchant_order_no,
    account_type: "IFSC",
    account_code: payout.account_code,
    account_number: payout.account_number,
    name: payout.beneficiary_name,
    mobile: payout.mobile,
    email: payout.email,
    amount: payout.amount,
    notify_url: `${baseUrl}/api/payout/webhook`,
    order_time: Math.floor(Date.now() / 1000),
    description: payout.remarks,
    customer_ip: payout.customer_ip
  };
  reqPayload.sign = signUwinpayParams(reqPayload);
  const resp = await fetchWithTimeout(
    resolveUwinpayEndpoint(UWINPAY_PAYOUT_PATH),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    12000
  );
  const parsed = await resp.json().catch(() => ({}));
  const codeNum = parsed?.code !== undefined ? Number(parsed.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0)) {
    throw new Error(parsed?.message || parsed?.msg || `UwinPay payout rejected (${resp.status})`);
  }
  const d = parsed?.data || parsed || {};
  return {
    status: mapUwinpayPayoutStatus(d?.status, d?.is_reverse),
    external_order_no: String(d?.order_no || d?.orderNo || "").trim(),
    utr: String(d?.identifier || d?.utr || d?.rrn || "").trim()
  };
}

async function queryUwinpayBalance() {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error("Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY");
  }
  const reqPayload = { merchant_code: UWINPAY_MERCHANT_CODE };
  reqPayload.sign = signUwinpayParams(reqPayload);
  const resp = await fetchWithTimeout(
    resolveUwinpayEndpoint(UWINPAY_BALANCE_PATH),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    8000
  );
  const json = await resp.json().catch(() => ({}));
  const codeNum = json?.code !== undefined ? Number(json.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0) || !json?.data) {
    throw new Error(json?.message || json?.msg || "Failed to fetch UwinPay balance");
  }
  return json.data;
}

// Static portals
app.get("/admin", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "admin.html")));
app.get("/merchant", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "merchant.html")));
app.use(express.static(PUBLIC_DIR));

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "novapay-single-gateway",
    webhookSigning: "HMAC-SHA256-BASE64",
    signingKeyScope: "GLOBAL",
    storageEngine: USE_PG ? "postgresql" : "json_file",
    uwinpayEnabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    directIntentRedirect: DIRECT_INTENT_REDIRECT,
    showPayPage: SHOW_PAY_PAGE,
    ordersCount: orders.size,
    payoutsCount: payouts.size,
    merchantsCount: portalState.merchants.length
  });
});

app.get("/api/debug/uwinpay-config", (_req, res) => {
  res.json({
    storageEngine: USE_PG ? "postgresql" : "json_file",
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayMerchantCode: UWINPAY_MERCHANT_CODE,
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    directIntentRedirect: DIRECT_INTENT_REDIRECT,
    showPayPage: SHOW_PAY_PAGE,
    hasPrivateKey: Boolean(UWINPAY_PRIVATE_KEY),
    hasPublicKey: Boolean(UWINPAY_PUBLIC_KEY),
    hasGlobalSigningKey: Boolean(WEBHOOK_SIGNING_KEY),
    ordersCount: orders.size,
    payoutsCount: payouts.size
  });
});

function handleAuthLogin(req, res, forcedRole = "") {
  const role = String(forcedRole || req.body?.role || "merchant").toLowerCase();
  const identifier = String(req.body?.email || req.body?.login_id || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (role === "admin") {
    if (identifier !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
      return res.status(401).json({ ok: false, error: "Invalid admin credentials" });
    }
    return res.json({
      ok: true,
      token: signSessionToken({ role: "admin", email: identifier, exp: Date.now() + 86400000 })
    });
  }

  const m = portalState.merchants.find(
    (x) =>
      String(x.login_id || "").toLowerCase() === identifier &&
      x.password_hash === hashPassword(password)
  );
  if (!m || m.active === false) {
    return res.status(401).json({ ok: false, error: "Invalid merchant credentials" });
  }
  return res.json({
    ok: true,
    token: signSessionToken({
      role: "merchant",
      merchantId: m.merchant_id,
      exp: Date.now() + 7 * 86400000
    }),
    merchant: toSafeMerchant(m),
    usdt_rate: portalState.usdtRate
  });
}

// Auth (supports both email and login_id)
app.post("/api/auth/login", (req, res) => handleAuthLogin(req, res));
app.post("/api/merchant/login", (req, res) => handleAuthLogin(req, res, "merchant"));

// Local payment slot rotation
app.get("/api/payment-options", async (req, res) => {
  const merchantId = String(req.query.merchant_id || defaultMerchant.merchant_id).trim();
  const slotId = String(req.query.slot_id || "").trim();
  const selected = pickPaymentOptionForMerchant(merchantId, slotId);
  await persistPortalState();
  return res.json({
    ok: true,
    merchant_id: merchantId,
    selected,
    options: portalState.paymentSlots.filter((s) => s.active && (s.upi_id || s.qr_url))
  });
});

// Create Order (H2H)
app.post("/api/h2h/create-order", async (req, res) => {
  try {
    const body = req.body || {};
    const numericAmount = Number(body.amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return res.status(400).json({ code: 400, message: "Invalid amount" });
    }

    const merchant = getMerchantById(String(body.merchant_id || defaultMerchant.merchant_id).trim());
    const orderId = `NP${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
    const baseUrl = getRequestBaseUrl(req);
    const defaultCheckoutUrl = `${baseUrl}/pay?order_id=${encodeURIComponent(orderId)}`;
    const amountStr = numericAmount.toFixed(2);

    let ext = null;
    let fallbackReason = "";
    if (UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY) {
      try {
        ext = await createUwinpayOrder({
          orderId,
          amountStr,
          note: body.note || `Order ${orderId}`,
          notifyUrl: `${baseUrl}/api/external/payin-webhook`,
          returnUrl: defaultCheckoutUrl,
          payer: { name: body.name, mobile: body.mobile, email: body.email },
          customerIp:
            body.customer_ip ||
            req.headers["x-forwarded-for"] ||
            req.socket?.remoteAddress ||
            ""
        });
      } catch (err) {
        fallbackReason = err.message;
        if (!ALLOW_UWINPAY_FALLBACK) return res.status(502).json({ code: 502, message: err.message });
      }
    }

    const slot = ext
      ? { slot_id: "UWINPAY", type: "DYNAMIC_QR", upi_id: "", qr_url: "" }
      : pickPaymentOptionForMerchant(merchant.merchant_id, body.slot_id || "");

    const requestedVpa = String(body.upi_vpa || "").trim();
    const effectiveVpa = ext
      ? isPlaceholderVpa(requestedVpa)
        ? ""
        : requestedVpa
      : isPlaceholderVpa(requestedVpa)
        ? slot.upi_id
        : requestedVpa;

    const rawDeeplink = ext?.upi_deeplink || ext?.reference || "";
    const intentAmount = extractIntentAmount(
      rawDeeplink,
      ext?.external_amount || amountStr
    );
    const directTarget =
      rawDeeplink ||
      ext?.payment_url ||
      (EXTERNAL_REDIRECT_DIRECT && ext?.payment_url ? ext.payment_url : "");

    const order = {
      order_id: orderId,
      external_order_no: ext?.external_order_no || "",
      external_amount: ext?.external_amount || "",
      intent_amount: intentAmount,
      external_payment_url: ext?.payment_url || "",
      uwinpay_reference: ext?.reference || "",
      upi_deeplink: ext?.upi_deeplink || "",
      app_deeplinks: ext?.app_deeplinks || { paytm: "", phonepe: "", gpay: "" },
      merchant_id: merchant.merchant_id,
      merchant_name: merchant.name,
      merchant_order_id: String(body.merchant_order_id || orderId).trim(),
      amount: amountStr,
      note: String(body.note || `Order ${orderId}`).trim(),
      upi_vpa: effectiveVpa,
      qr_url: slot.qr_url || "",
      payment_type: slot.type || "DYNAMIC_QR",
      payment_slot: slot.slot_id,
      fallback_reason: fallbackReason,
      checkout_url:
        DIRECT_INTENT_REDIRECT && !SHOW_PAY_PAGE && directTarget
          ? directTarget
          : defaultCheckoutUrl,
      intent_url: directTarget || defaultCheckoutUrl,
      notify_url: String(body.notify_url || merchant.callback_url || "").trim(),
      status: "PENDING",
      utr: "",
      submitted_utr: "",
      credited: false,
      paid_webhook_dispatched: false,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    await persistOrder(order);
    return res.json({ code: 200, data: order });
  } catch (err) {
    return res.status(502).json({ code: 502, message: err.message || "Order creation failed" });
  }
});

// Order Status (local DB + UwinPay query only)
app.get("/api/h2h/order/:orderId", async (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) return res.status(404).json({ code: 404, message: "Order not found" });

  if (order.status === "PENDING" && order.payment_slot === "UWINPAY") {
    try {
      const qData = await queryUwinpayOrder(order);
      if (qData && mapUwinpayPayinStatus(qData.status) === "PAID") {
        const merchant = getMerchantById(order.merchant_id);
        order.status = "PAID";
        if (qData.identifier) order.utr = String(qData.identifier).trim();
        order.updated_at = new Date().toISOString();
        creditOrderIfPaid(order, merchant);
        const shouldDispatch = !order.paid_webhook_dispatched;
        order.paid_webhook_dispatched = true;
        await Promise.all([persistOrder(order), persistPortalState()]);
        if (shouldDispatch) await deliverMerchantCallbackWithRetry(merchant, order);
      }
    } catch (_) {}
  }

  return res.json({ code: 200, data: order });
});

app.get("/api/order-status/:orderId", (req, res) => {
  const order = orders.get(req.params.orderId) || null;
  const merchant = getMerchantById(order?.merchant_id);
  return res.json({ ok: true, order, balance: merchant?.balance || 0 });
});

app.post("/api/orders/:orderId/utr", async (req, res) => {
  const order = orders.get(String(req.params.orderId || "").trim());
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });
  const utr = String(req.body?.utr || "").trim();
  if (!utr) return res.json({ ok: true, skipped: true });
  order.submitted_utr = utr;
  if (!order.utr) order.utr = utr;
  order.updated_at = new Date().toISOString();
  await persistOrder(order);
  return res.json({ ok: true, order_id: order.order_id, utr });
});

// Idempotent UwinPay Pay-in Webhook
app.post("/api/external/payin-webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (ENFORCE_UWINPAY_CALLBACK_SIG && !sigCheck.skipped && !sigCheck.verified) {
      await recordWebhookLog({
        type: "inbound_payin_webhook",
        status: 401,
        ok: false,
        payload: body
      });
      return res.status(401).send("invalid_sign");
    }

    const refId = String(body.merchant_order_no || body.order_id || "").trim();
    const order =
      orders.get(refId) ||
      Array.from(orders.values()).find(
        (o) => body.order_no && o.external_order_no === String(body.order_no)
      );
    if (!order) return res.status(404).send("order_not_found");

    const mappedStatus = mapUwinpayPayinStatus(body.status);
    const utr = String(body.identifier || body.utr || "").trim();
    if (utr) order.utr = utr;
    order.updated_at = new Date().toISOString();

    const eventKey = `payin:${order.order_id}:${mappedStatus}:${utr || "no-utr"}`;
    const isFirstTime = await recordWebhookEventOnce(eventKey);
    const merchant = getMerchantById(order.merchant_id);

    const shouldDispatch = mappedStatus === "PAID" && !order.paid_webhook_dispatched;
    if (mappedStatus === "PAID") {
      order.status = "PAID";
      order.paid_webhook_dispatched = true;
      if (isFirstTime) creditOrderIfPaid(order, merchant);
    } else if (mappedStatus === "FAILED" && order.status !== "PAID") {
      order.status = "FAILED";
    }

    await Promise.all([persistOrder(order), persistPortalState()]);
    const forward = shouldDispatch ? await deliverMerchantCallbackWithRetry(merchant, order) : null;
    await recordWebhookLog({
      type: "inbound_payin_webhook",
      status: 200,
      ok: true,
      order_id: order.order_id,
      merchant_id: order.merchant_id,
      forward
    });
    return res.status(200).send("ok");
  } catch (err) {
    console.error("Pay-in webhook error:", err);
    return res.status(500).send("error");
  }
});

// Payouts + Idempotent Webhook
app.get("/api/payout/balance", async (_req, res) => {
  try {
    const data = await queryUwinpayBalance();
    return res.json({ code: 200, data });
  } catch (err) {
    return res.status(502).json({ code: 502, message: err.message });
  }
});

app.post("/api/payout/create", async (req, res) => {
  try {
    const body = req.body || {};
    const check = validateBankPayoutInput({
      account_number: body.account_number || body.account_no,
      account_code: body.account_code || body.ifsc,
      amount: body.amount
    });
    if (!check.ok) return res.status(400).json({ code: 400, message: check.error });

    const payoutId = `PO${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
    const payout = {
      payout_id: payoutId,
      external_order_no: "",
      merchant_id: String(body.merchant_id || defaultMerchant.merchant_id).trim(),
      merchant_order_no: String(body.merchant_order_no || payoutId).trim(),
      account_type: "IFSC",
      account_code: check.account_code,
      account_number: check.account_number,
      amount: check.amount,
      fee: "",
      beneficiary_name: String(body.name || body.beneficiary_name || "Beneficiary").trim(),
      mobile: String(body.mobile || "9999999999").trim(),
      email: String(body.email || "payout@novopay.local").trim(),
      remarks: String(body.description || body.remarks || `Payout ${payoutId}`).slice(0, 80),
      customer_ip: normalizeIpv4(
        body.customer_ip || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || ""
      ),
      status: "PENDING",
      is_reverse: 0,
      utr: "",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };

    const providerResult = await initiateUwinpayPayout(payout, getRequestBaseUrl(req));
    payout.status = providerResult.status;
    payout.external_order_no = providerResult.external_order_no;
    if (providerResult.utr) payout.utr = providerResult.utr;
    await persistPayout(payout);
    return res.json({ code: 200, data: payout });
  } catch (err) {
    return res.status(502).json({ code: 502, message: err.message });
  }
});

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
      Array.from(payouts.values()).find(
        (p) => body.order_no && p.external_order_no === String(body.order_no)
      );
    if (!payout) return res.status(404).send("payout_not_found");

    const nextStatus = mapUwinpayPayoutStatus(body.status, body.is_reverse);
    const utr = String(body.identifier || body.utr || "").trim();
    const eventKey = `payout:${payout.payout_id}:${nextStatus}:${utr || "no-utr"}`;
    const isFirstTime = await recordWebhookEventOnce(eventKey);

    if (body.order_no) payout.external_order_no = String(body.order_no).trim();
    if (body.fee !== undefined) payout.fee = String(body.fee).trim();
    if (body.is_reverse !== undefined) payout.is_reverse = Number(body.is_reverse);
    if (utr) payout.utr = utr;

    if (
      isFirstTime &&
      ["FAILED", "REVERSED"].includes(nextStatus) &&
      !["FAILED", "REVERSED"].includes(payout.status)
    ) {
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
    await recordWebhookLog({
      type: "inbound_payout_webhook",
      status: 200,
      ok: true,
      payout_id: payout.payout_id,
      payout_status: nextStatus
    });
    return res.status(200).send("ok");
  } catch (err) {
    console.error("Payout webhook error:", err);
    return res.status(500).send("error");
  }
});

// Admin & Merchant routes
app.get("/api/admin/overview", requireAdmin, (_req, res) => {
  const merchantsList = portalState.merchants.map(toSafeMerchant);
  const ordersList = Array.from(orders.values()).sort(
    (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at)
  );
  const bankPayoutsList = Array.from(payouts.values()).sort(
    (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at)
  );
  return res.json({
    ok: true,
    usdt_rate: portalState.usdtRate,
    payment_slots: portalState.paymentSlots,
    providers: portalState.providers,
    settlementAccounts: portalState.settlementAccounts,
    stats: {
      merchantCount: merchantsList.length,
      orderCount: ordersList.length,
      creditedCount: creditedOrders.size,
      totalMerchantBalance: Number(
        merchantsList.reduce((s, m) => s + Number(m.balance || 0), 0).toFixed(2)
      ),
      paidOrderVolume: Number(
        ordersList
          .filter((o) => o.status === "PAID")
          .reduce((s, o) => s + Number(o.amount || 0), 0)
          .toFixed(2)
      ),
      bankPayoutCount: bankPayoutsList.length
    },
    merchants: merchantsList,
    orders: ordersList,
    withdrawals: portalState.withdrawals,
    bank_payouts: bankPayoutsList,
    logs: portalState.webhookLogs.slice(-50).reverse()
  });
});

app.post("/api/admin/payment-slots", requireAdmin, async (req, res) => {
  portalState.paymentSlots = normalizeSlots(req.body?.slots);
  await persistPortalState();
  return res.json({ ok: true, payment_slots: portalState.paymentSlots });
});

app.post("/api/admin/settings/usdt-rate", requireAdmin, async (req, res) => {
  const rate = Number(req.body?.usdt_rate);
  if (!Number.isFinite(rate) || rate <= 0) {
    return res.status(400).json({ ok: false, error: "Invalid rate" });
  }
  portalState.usdtRate = Number(rate.toFixed(2));
  await persistPortalState();
  return res.json({ ok: true, usdt_rate: portalState.usdtRate });
});

app.post("/api/admin/merchants", requireAdmin, async (req, res) => {
  const name = String(req.body?.name || "").trim();
  if (!name) return res.status(400).json({ ok: false, error: "Merchant name is required" });
  const merchantId = `MERCH_${Date.now().toString(36).toUpperCase()}`;
  const password =
    String(req.body?.password || "").trim() || crypto.randomBytes(6).toString("hex");
  const loginId = String(
    req.body?.login_id || req.body?.email || `user_${merchantId.toLowerCase()}`
  )
    .trim()
    .toLowerCase();

  if (
    portalState.merchants.some((m) => String(m.login_id || "").toLowerCase() === loginId)
  ) {
    return res
      .status(409)
      .json({ ok: false, error: "A merchant with this email/login already exists" });
  }

  const merchant = {
    merchant_id: merchantId,
    name,
    login_id: loginId,
    password_hash: hashPassword(password),
    api_key: `np_live_${crypto.randomBytes(12).toString("hex")}`,
    webhook_secret: "",
    previous_webhook_secret: "",
    webhook_secret_rotated_at: "",
    callback_url: String(req.body?.callback_url || "").trim(),
    payment_mode: String(req.body?.payment_mode || "ROTATE_ALL").trim(),
    fee_percent: Number(req.body?.fee_percent ?? req.body?.payinRatePct ?? 0),
    payout_fee_percent: Number(req.body?.payout_fee_percent ?? req.body?.payoutRatePct ?? 0),
    payout_flat_fee: Number(req.body?.payout_flat_fee ?? req.body?.payoutFlatFee ?? 0),
    balance: Number(req.body?.balance || 0),
    active: true,
    created_at: new Date().toISOString()
  };
  portalState.merchants.push(merchant);
  await persistPortalState();

  const safe = toSafeMerchant(merchant);
  return res.json({
    ok: true,
    data: { id: merchant.merchant_id, apiKey: merchant.api_key },
    merchant: safe,
    signing_key_scope: "GLOBAL",
    generated_password: password
  });
});

app.patch("/api/admin/merchants/:id/rates", requireAdmin, async (req, res) => {
  const id = String(req.params.id || "").trim();
  const merchant = portalState.merchants.find((m) => m.merchant_id === id);
  if (!merchant) return res.status(404).json({ ok: false, error: "Merchant not found" });

  const body = req.body || {};
  if (body.payinRatePct !== undefined) merchant.fee_percent = Number(body.payinRatePct || 0);
  if (body.fee_percent !== undefined) merchant.fee_percent = Number(body.fee_percent || 0);
  if (body.payoutRatePct !== undefined) merchant.payout_fee_percent = Number(body.payoutRatePct || 0);
  if (body.payoutFlatFee !== undefined) merchant.payout_flat_fee = Number(body.payoutFlatFee || 0);
  if (body.status !== undefined) {
    merchant.active = String(body.status).toUpperCase() !== "SUSPENDED";
  }
  const adj = Number(body.creditBalance || 0);
  if (Number.isFinite(adj) && adj !== 0) {
    merchant.balance = Number((Number(merchant.balance || 0) + adj).toFixed(2));
  }

  await persistPortalState();
  return res.json({ ok: true, merchant: toSafeMerchant(merchant) });
});

app.patch("/api/admin/withdrawals/:id", requireAdmin, async (req, res) => {
  const id = String(req.params.id || "").trim();
  const w = portalState.withdrawals.find((x) => x.id === id);
  if (!w) return res.status(404).json({ ok: false, error: "Withdrawal not found" });

  const nextStatus = String(req.body?.status || "").toUpperCase();
  if (!["APPROVED", "REJECTED"].includes(nextStatus)) {
    return res.status(400).json({ ok: false, error: "Status must be APPROVED or REJECTED" });
  }

  if (nextStatus === "REJECTED" && w.status !== "REJECTED") {
    const m = portalState.merchants.find((x) => x.merchant_id === w.merchant_id);
    if (m && Number(w.amount || 0) > 0) {
      m.balance = Number((Number(m.balance || 0) + Number(w.amount)).toFixed(2));
    }
  }

  w.status = nextStatus;
  w.updated_at = new Date().toISOString();
  await persistPortalState();
  return res.json({ ok: true, withdrawal: w });
});

app.post("/api/admin/providers", requireAdmin, async (req, res) => {
  const body = req.body || {};
  const name = String(body.name || "").trim();
  if (!name) return res.status(400).json({ ok: false, error: "Provider name is required" });

  const provider = {
    id: `PRV_${Date.now().toString(36).toUpperCase()}`,
    name,
    type: String(body.type || "UWINPAY_RSA").trim(),
    endpointUrl: String(body.endpointUrl || "").trim(),
    priority: Number(body.priority || portalState.providers.length + 1),
    enabled: body.enabled !== false,
    autoRoute: body.autoRoute !== false
  };
  portalState.providers.push(provider);
  await persistPortalState();
  return res.json({ ok: true, provider });
});

app.patch("/api/admin/providers/:id", requireAdmin, async (req, res) => {
  const id = String(req.params.id || "").trim();
  const provider = portalState.providers.find((p) => p.id === id);
  if (!provider) return res.status(404).json({ ok: false, error: "Provider not found" });

  const body = req.body || {};
  if (body.enabled !== undefined) provider.enabled = Boolean(body.enabled);
  if (body.autoRoute !== undefined) provider.autoRoute = Boolean(body.autoRoute);
  if (body.priority !== undefined) provider.priority = Number(body.priority || provider.priority);

  await persistPortalState();
  return res.json({ ok: true, provider });
});

app.put("/api/admin/settlement-accounts", requireAdmin, async (req, res) => {
  const def = createDefaultSettlementAccounts();
  const body = req.body || {};
  portalState.settlementAccounts = {
    collectionBank: { ...def.collectionBank, ...(body.collectionBank || {}) },
    payoutBank: { ...def.payoutBank, ...(body.payoutBank || {}) }
  };
  await persistPortalState();
  return res.json({ ok: true, settlementAccounts: portalState.settlementAccounts });
});

app.post("/api/admin/orders/:orderId/settle", requireAdmin, async (req, res) => {
  const order = orders.get(String(req.params.orderId || "").trim());
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });
  const utr = String(req.body?.utr || "").trim();
  order.status = "PAID";
  if (utr) order.utr = utr;
  order.updated_at = new Date().toISOString();
  const merchant = getMerchantById(order.merchant_id);
  creditOrderIfPaid(order, merchant);
  await Promise.all([persistOrder(order), persistPortalState()]);
  const forward = await deliverMerchantCallbackWithRetry(merchant, order);
  return res.json({ ok: true, order, merchant_balance: merchant.balance, forward });
});

app.post("/api/admin/orders/:orderId/replay", requireAdmin, async (req, res) => {
  const order = orders.get(String(req.params.orderId || "").trim());
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });
  const merchant = getMerchantById(order.merchant_id);
  const forward = await deliverMerchantCallbackWithRetry(merchant, order);
  return res.json({ ok: true, order, forward });
});

app.post("/api/admin/reconcile-statement", requireAdmin, async (req, res) => {
  const entries = Array.isArray(req.body?.entries) ? req.body.entries : [];
  const matched = [];
  for (const rawEntry of entries) {
    const entryAmt = Number(rawEntry?.amount);
    const entryUtr = String(rawEntry?.utr || "").trim();
    if (!Number.isFinite(entryAmt) || entryAmt <= 0) continue;
    const candidate = Array.from(orders.values()).find(
      (o) =>
        String(o.status || "").toUpperCase() !== "PAID" &&
        Math.abs(Number(o.amount || 0) - entryAmt) < 0.01
    );
    if (!candidate) continue;
    candidate.status = "PAID";
    if (entryUtr) candidate.utr = entryUtr;
    candidate.updated_at = new Date().toISOString();
    const merchant = getMerchantById(candidate.merchant_id);
    creditOrderIfPaid(candidate, merchant);
    await persistOrder(candidate);
    const forward = await deliverMerchantCallbackWithRetry(merchant, candidate);
    matched.push({ order_id: candidate.order_id, amount: entryAmt, utr: entryUtr, forward });
  }
  await persistPortalState();
  return res.json({ ok: true, matched_count: matched.length, matched });
});

app.get("/api/merchant/dashboard", requireMerchant, (req, res) => {
  const mid = req.merchant.merchant_id;
  return res.json({
    ok: true,
    merchant: toSafeMerchant(req.merchant),
    usdt_rate: portalState.usdtRate,
    orders: Array.from(orders.values()).filter((o) => o.merchant_id === mid),
    withdrawals: portalState.withdrawals.filter((w) => w.merchant_id === mid),
    payouts: Array.from(payouts.values()).filter((p) => p.merchant_id === mid)
  });
});

// Reveal global webhook signing key after re-verifying merchant password
app.post("/api/merchant/webhook-secret/reveal", requireMerchant, (req, res) => {
  const password = String(req.body?.password || "");
  if (!password) {
    return res
      .status(400)
      .json({ ok: false, error: "Password is required to reveal webhook signing key." });
  }
  const merchant = portalState.merchants.find((m) => m.merchant_id === req.merchant.merchant_id);
  if (!merchant || merchant.active === false) {
    return res.status(404).json({ ok: false, error: "Merchant not found." });
  }
  if (merchant.password_hash !== hashPassword(password)) {
    return res.status(401).json({ ok: false, error: "Invalid credentials." });
  }
  if (!WEBHOOK_SIGNING_KEY) {
    return res
      .status(404)
      .json({ ok: false, error: "Global webhook signing key is not configured." });
  }
  const masked = maskSecret(WEBHOOK_SIGNING_KEY);
  return res.json({
    ok: true,
    merchant_id: merchant.merchant_id,
    signing_key: WEBHOOK_SIGNING_KEY,
    signing_key_masked: masked,
    webhook_secret: WEBHOOK_SIGNING_KEY,
    webhook_secret_masked: masked
  });
});

// Global signing key is managed by admin; per-merchant rotation is disabled
app.post("/api/merchant/webhook-secret/rotate", requireMerchant, (_req, res) => {
  return res.status(403).json({
    ok: false,
    error: "Webhook signing key is shared globally and managed by admin."
  });
});

app.get("/api/merchant/webhooks", requireMerchant, (req, res) => {
  const mid = req.merchant.merchant_id;
  const logs = portalState.webhookLogs.filter((l) => l.merchant_id === mid).slice(-50).reverse();
  return res.json({ ok: true, logs });
});

// Direct Intent Redirect / Fallback Checkout Page
app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "").trim();
  const order = orderId ? orders.get(orderId) : null;
  if (!order) {
    return res.status(404).type("html").send("<h2>Order Not Found</h2>");
  }

  const rawDeeplink = String(order.upi_deeplink || order.uwinpay_reference || "").trim();
  const intentAmount = extractIntentAmount(
    rawDeeplink,
    order.intent_amount || order.external_amount || order.amount
  );
  const amountStr = Number(order.amount || 0).toFixed(2);
  const vpa = !isPlaceholderVpa(order.upi_vpa) ? String(order.upi_vpa).trim() : "";

  const fallbackUpi = vpa
    ? `upi://pay?${new URLSearchParams({
        pa: vpa,
        pn: MERCHANT_DISPLAY_NAME,
        tr: order.order_id,
        tn: `Order ${order.order_id}`,
        am: intentAmount,
        cu: "INR"
      }).toString()}`
    : "";

  const baseUpi = rawDeeplink.startsWith("upi://") ? rawDeeplink : fallbackUpi;

  function toAndroidIntent(upiUri, pkg) {
    if (!upiUri || !upiUri.startsWith("upi://")) return "";
    const query = upiUri.slice("upi://".length);
    return `intent://${query}#Intent;scheme=upi;package=${pkg};end`;
  }

  const links = {
    paytm: order.app_deeplinks?.paytm || baseUpi,
    paytmIntent: toAndroidIntent(baseUpi, "net.one97.paytm"),
    phonepe: order.app_deeplinks?.phonepe || baseUpi,
    phonepeIntent: toAndroidIntent(baseUpi, "com.phonepe.app"),
    gpay: order.app_deeplinks?.gpay || baseUpi,
    gpayIntent: toAndroidIntent(baseUpi, "com.google.android.apps.nbu.paisa.user"),
    other: baseUpi || order.external_payment_url || "",
    hosted: order.external_payment_url || ""
  };

  const directTarget = links.other || links.hosted;
  if (DIRECT_INTENT_REDIRECT && !SHOW_PAY_PAGE && directTarget) {
    return res.redirect(302, directTarget);
  }

  const ttlSeconds = 600; // 10 minutes
  const createdMs = Date.parse(order.created_at || "") || Date.now();
  const remainingSeconds = Math.max(
    0,
    Math.floor((createdMs + ttlSeconds * 1000 - Date.now()) / 1000)
  );

  const supportEmail = escapeHtmlAttr(process.env.SUPPORT_EMAIL || "support@novopay.local");

  return res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #eef2f9; color: #1f2937; margin: 0; min-height: 100vh; display: flex; flex-direction: column; }
    .topbar { background: #4a73f3; color: #fff; padding: 16px 20px; font-size: 20px; font-weight: 600; display: flex; align-items: center; justify-content: center; gap: 10px; }
    .timer-pill { background: rgba(255, 255, 255, 0.2); border: 1px solid rgba(255, 255, 255, 0.35); border-radius: 999px; padding: 3px 10px; font-size: 13px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .hero { background: #4a73f3; padding: 0 16px 28px; border-bottom-left-radius: 28px; border-bottom-right-radius: 28px; }
    .amount-card { max-width: 440px; margin: 0 auto; background: #fff; border-radius: 14px; padding: 18px 20px; box-shadow: 0 8px 24px rgba(30, 58, 138, 0.14); }
    .amount-label { font-size: 14px; color: #4b5563; font-weight: 500; }
    .amount-val { font-size: 32px; font-weight: 800; color: #2563eb; margin-top: 4px; }
    .meta { font-size: 12px; color: #6b7280; margin-top: 6px; line-height: 1.45; }
    .wrap { width: 100%; max-width: 440px; margin: -12px auto 0; padding: 0 14px 24px; flex: 1; }
    .panel { background: #fff; border-radius: 16px; padding: 20px 16px; box-shadow: 0 4px 16px rgba(15, 23, 42, 0.06); }
    .section-title { font-size: 14px; color: #4b5563; margin-bottom: 14px; font-weight: 500; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .tile { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 13px 12px; border-radius: 10px; border: 1px solid #e5e7eb; background: #fff; font-size: 14px; font-weight: 700; cursor: pointer; transition: transform .08s ease; }
    .tile:active { transform: scale(0.98); }
    .tile:disabled { opacity: 0.55; cursor: not-allowed; }
    .tile-left { display: flex; align-items: center; gap: 9px; min-width: 0; }
    .tile-other { color: #1f2937; grid-column: 1 / -1; justify-content: space-between; background: #f8fafc; }
    .chev { color: #9ca3af; font-weight: 600; }
    .rules { margin-top: 22px; padding: 14px; border-top: 2px dashed #f87171; border-bottom: 2px dashed #60a5fa; color: #db2777; font-size: 13px; line-height: 1.6; }
    .status { margin-top: 14px; font-size: 12px; color: #6b7280; text-align: center; }
    .footer { text-align: center; padding: 16px; font-size: 12px; color: #6b7280; }
  </style>
</head>
<body>
  <div class="topbar">
    <span>Payment</span>
    <span class="timer-pill" id="timerBadge">--:--</span>
  </div>
  <div class="hero">
    <div class="amount-card">
      <div class="amount-label">Intent Amount Payable</div>
      <div class="amount-val">₹ ${escapeHtmlAttr(intentAmount)}</div>
      <div class="meta">
        Order Amount: ₹ ${escapeHtmlAttr(amountStr)}<br/>
        Order ID: ${escapeHtmlAttr(order.order_id)}
      </div>
    </div>
  </div>
  <div class="wrap">
    <div class="panel" id="payBox">
      <div class="section-title">Choose a payment method to pay</div>
      <div class="grid">
        <button class="tile" onclick="openLink('paytm')">
          <span class="tile-left">
            <svg width="26" height="26" viewBox="0 0 28 28" aria-hidden="true">
              <rect width="28" height="28" rx="7" fill="#002970"/>
              <path d="M6.5 18.5V9.5h4.4c2.3 0 3.7 1.2 3.7 3.1 0 1.9-1.4 3.1-3.7 3.1H9.1v2.8H6.5zm2.6-4.8h1.6c1 0 1.5-.4 1.5-1.1 0-.7-.5-1.1-1.5-1.1H9.1v2.2z" fill="#fff"/>
              <circle cx="19.5" cy="14" r="3.4" fill="#00baf2"/>
              <path d="M18.3 14l1.1 1.2 2.1-2.3" stroke="#fff" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <span>Paytm</span>
          </span>
          <span class="chev">&gt;</span>
        </button>
        <button class="tile" onclick="openLink('phonepe')">
          <span class="tile-left">
            <svg width="26" height="26" viewBox="0 0 28 28" aria-hidden="true">
              <rect width="28" height="28" rx="7" fill="#5f259f"/>
              <path d="M16.8 7.5h-4.1c-1.4 0-2.4 1-2.4 2.4v1.4H8.6v2.2h1.7v4.2c0 1.5 1.1 2.8 2.6 2.8h1.6v-2.2h-1.3c-.4 0-.7-.3-.7-.7v-4.4h2.5v-2.2h-2.5V10c0-.3.2-.5.5-.5h3.6V7.5z" fill="#fff"/>
              <circle cx="19.8" cy="19.5" r="2.2" fill="#a855f7"/>
            </svg>
            <span>PhonePe</span>
          </span>
          <span class="chev">&gt;</span>
        </button>
        <button class="tile" onclick="openLink('gpay')">
          <span class="tile-left">
            <svg width="26" height="26" viewBox="0 0 24 24" aria-hidden="true">
              <rect width="24" height="24" rx="6" fill="#fff" stroke="#e5e7eb"/>
              <path fill="#4285F4" d="M19.2 12.2c0-.5 0-.9-.1-1.3H12v2.5h4.1c-.2 1-.7 1.8-1.6 2.3v1.9h2.6c1.5-1.4 2.1-3.4 2.1-5.4z"/>
              <path fill="#34A853" d="M12 20c2.1 0 3.9-.7 5.2-1.9l-2.6-1.9c-.7.5-1.6.8-2.6.8-2 0-3.7-1.3-4.3-3.1H5v2c1.3 2.6 4 4.1 7 4.1z"/>
              <path fill="#FBBC05" d="M7.7 13.9c-.2-.5-.3-1.2-.3-1.9s.1-1.4.3-1.9v-2H5A8 8 0 0 0 5 15.9l2.7-2z"/>
              <path fill="#EA4335" d="M12 7c1.1 0 2.2.4 3 1.2l2.2-2.2C15.9 4.7 14.1 4 12 4 9 4 6.3 5.5 5 8.1l2.7 2C8.3 8.3 10 7 12 7z"/>
            </svg>
            <span>GPay</span>
          </span>
          <span class="chev">&gt;</span>
        </button>
        <button class="tile tile-other" onclick="openLink('other')">
          <span class="tile-left">
            <svg width="26" height="26" viewBox="0 0 28 28" aria-hidden="true">
              <rect width="28" height="28" rx="7" fill="#f8fafc" stroke="#cbd5e1"/>
              <path d="M13.8 6.2L19.6 14l-5.8 7.8-2.1-2.8 3.7-5-3.7-5 2.1-2.8z" fill="#ed7d31"/>
              <path d="M9.6 6.2L15.4 14l-5.8 7.8-2.1-2.8 3.7-5-3.7-5 2.1-2.8z" fill="#097939"/>
            </svg>
            <span>Other UPI / App</span>
          </span>
          <span class="chev">&gt;</span>
        </button>
      </div>
      <div class="rules">
        1. Please make sure you have installed the app<br/>
        2. Don't pay for the same link repeatedly
      </div>
      <div class="status" id="pollNote">Waiting for payment confirmation...</div>
    </div>
  </div>
  <div class="footer">7x24 help: ${supportEmail}</div>
  <script>
    const orderId = ${JSON.stringify(order.order_id)};
    const links = ${JSON.stringify(links)};
    const hasDirectUpi = Boolean(links.other && links.other.startsWith("upi://"));
    let remaining = ${remainingSeconds};
    let expired = false;

    const timerBadge = document.getElementById("timerBadge");
    function setStatus(msg) {
      const el = document.getElementById("pollNote");
      if (el) el.textContent = msg;
    }
    function renderCountdown() {
      const safe = Math.max(0, remaining);
      const m = String(Math.floor(safe / 60)).padStart(2, "0");
      const s = String(safe % 60).padStart(2, "0");
      if (timerBadge) timerBadge.textContent = m + ":" + s;
    }
    function disableTiles() {
      document.querySelectorAll("button.tile").forEach((b) => { b.disabled = true; });
    }
    function openLink(app) {
      if (expired) return;
      const isAndroid = /Android/i.test(navigator.userAgent || "");
      const intentUri = links[app + "Intent"] || "";
      const directUri = links[app] || "";

      if (app === "other") {
        const target = links.other || links.hosted;
        if (target) window.location.href = target;
        return;
      }

      if (!hasDirectUpi && !directUri.startsWith("upi://")) {
        setStatus("Gateway did not return a UPI intent link; use Other UPI / App or scan QR.");
        if (links.hosted) {
          window.open(links.hosted, "_blank", "noopener,noreferrer");
        }
        return;
      }

      if (isAndroid && intentUri) {
        window.location.href = intentUri;
        return;
      }

      window.location.href = directUri || links.other;
    }

    renderCountdown();
    const countdown = setInterval(() => {
      if (remaining <= 0) {
        expired = true;
        clearInterval(countdown);
        clearInterval(timer);
        disableTiles();
        setStatus("Payment window expired. Please create a new order.");
        return;
      }
      remaining -= 1;
      renderCountdown();
    }, 1000);

    const timer = setInterval(async () => {
      if (expired) return;
      try {
        const r = await fetch("/api/h2h/order/" + encodeURIComponent(orderId), { cache: "no-store" });
        const d = await r.json();
        const st = String(d?.data?.status || "").toUpperCase();
        if (st === "PAID" || st === "SUCCESS") {
          clearInterval(timer);
          clearInterval(countdown);
          if (timerBadge) timerBadge.textContent = "PAID";
          document.getElementById("payBox").innerHTML = "<h3 style='color:#059669;margin:0 0 8px;'>Payment Confirmed</h3><p style='margin:0;'>UTR: " + (d.data.utr || "-") + "</p>";
        }
      } catch (_) {}
    }, 3000);
  </script>
</body>
</html>`);
});

initStorage()
  .then(() => app.listen(PORT, () => console.log(`NovaPay single gateway listening on ${PORT}`)))
  .catch((err) => {
    console.error("Storage init failed:", err);
    process.exit(1);
  });