import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";
import pg from "pg";

const { Pool } = pg;
const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-api-key, Authorization");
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

const UWINPAY_BASE_URL = (
  process.env.UWINPAY_BASE_URL || UWINPAY_BASE_URL_DEFAULT
)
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
const UWINPAY_ACCOUNT_TYPE = (
  process.env.UWINPAY_ACCOUNT_TYPE || "UPI/IFSC"
).trim();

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

function escapeHtmlAttr(val) {
  return String(val || "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function normalizePem(keyStr, kind) {
  if (!keyStr || keyStr.startsWith("PASTE_")) {
    return { pem: "", error: "missing" };
  }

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

  if (!cleaned) {
    return { pem: "", error: "empty_after_strip" };
  }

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
          `-----BEGIN PUBLIC KEY-----\n${wrapped}\n-----END PUBLIC KEY-----`,
          `-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`
        ];

  let lastErr = "invalid_pem";
  for (const pem of [...new Set(candidates)]) {
    try {
      if (kind === "private") {
        crypto.createPrivateKey({ key: pem, format: "pem" });
      } else {
        crypto.createPublicKey({ key: pem, format: "pem" });
      }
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

if (UWINPAY_PRIVATE_KEY_RAW && !UWINPAY_PRIVATE_KEY) {
  console.warn("UWINPAY_PRIVATE_KEY failed PEM validation:", privateKeyResult.error);
}
if (UWINPAY_PUBLIC_KEY_RAW && !UWINPAY_PUBLIC_KEY) {
  console.warn("UWINPAY_PUBLIC_KEY failed PEM validation:", publicKeyResult.error);
}

function normalizeIpv4(rawIp) {
  const cleaned = String(rawIp || "")
    .split(",")[0]
    .replace(/^::ffff:/i, "")
    .trim();
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) ? cleaned : "103.0.0.1";
}

function resolveUwinpayEndpoint(pathOrUrl) {
  const raw = String(pathOrUrl || "").trim();
  if (!raw) return "";
  if (/^https?:\/\//i.test(raw)) return raw;
  const normalized = raw.startsWith("/") ? raw : `/${raw}`;
  return `${UWINPAY_BASE_URL}${normalized}`;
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

async function syncOrderStatusFromWebhook(order) {
  if (!order || String(order.status || "").toUpperCase() !== "PENDING") return order;
  try {
    const whOrigin = getWebhookOrigin();
    const resp = await fetchWithTimeout(
      `${whOrigin}/api/order-status/${encodeURIComponent(order.order_id)}`,
      { cache: "no-store" },
      5000
    );
    if (!resp.ok) return order;
    const data = await resp.json().catch(() => null);
    const whOrder = data?.order;
    const whStatus = String(whOrder?.status || "").toUpperCase();

    if (whStatus === "PAID" || whStatus === "SUCCESS") {
      order.status = "PAID";
      if (whOrder?.utr) order.utr = String(whOrder.utr).trim();
      await persistOrder(order);
    } else if (whStatus === "FAILED" || whStatus === "EXPIRED" || whStatus === "CANCELLED") {
      order.status = whStatus;
      await persistOrder(order);
    }
  } catch (_) {}
  return order;
}

function validateBankPayoutInput({ account_number, account_code, amount }) {
  const cleanAccount = String(account_number || "").replace(/\s+/g, "").trim();
  const cleanIfsc = String(account_code || "").replace(/\s+/g, "").toUpperCase().trim();
  const numericAmount = Number(amount);

  if (!/^\d{9,18}$/.test(cleanAccount)) {
    return { ok: false, error: "Invalid account_number (must be 9 to 18 digits)" };
  }
  if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(cleanIfsc)) {
    return {
      ok: false,
      error: "Invalid IFSC / account_code (expected 11-character format like HDFC0000123)"
    };
  }
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return { ok: false, error: "Invalid amount (must be greater than 0)" };
  }
  return {
    ok: true,
    account_number: cleanAccount,
    account_code: cleanIfsc,
    amount: numericAmount.toFixed(2)
  };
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
  if ([3, 4, 5].includes(stNum) || ["FAILED", "FAIL", "REJECTED", "CANCELLED"].includes(stStr)) {
    return "FAILED";
  }
  if (stNum === 1 || ["PROCESSING", "IN_PROCESS"].includes(stStr)) return "PROCESSING";
  return "PENDING";
}

const DATA_FILE = path.resolve((process.env.ORDERS_FILE || "./orders.json").trim());
const PAYOUTS_FILE = path.resolve((process.env.PAYOUTS_FILE || "./payouts.json").trim());
const orders = new Map();
const payouts = new Map();

function ensureParentDir(filePath) {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  } catch (_) {}
}

function loadOrdersJson() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) orders.set(key, val);
    }
  } catch (err) {
    console.error("Failed to load orders JSON:", err.message);
  }
}

function saveOrdersJson() {
  try {
    ensureParentDir(DATA_FILE);
    fs.writeFileSync(DATA_FILE, JSON.stringify(Object.fromEntries(orders.entries()), null, 2));
  } catch (err) {
    console.error("Failed to save orders JSON:", err.message);
  }
}

function loadPayoutsJson() {
  try {
    if (!fs.existsSync(PAYOUTS_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(PAYOUTS_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) payouts.set(key, val);
    }
  } catch (err) {
    console.error("Failed to load payouts JSON:", err.message);
  }
}

function savePayoutsJson() {
  try {
    ensureParentDir(PAYOUTS_FILE);
    fs.writeFileSync(PAYOUTS_FILE, JSON.stringify(Object.fromEntries(payouts.entries()), null, 2));
  } catch (err) {
    console.error("Failed to save payouts JSON:", err.message);
  }
}

async function initStorage() {
  if (!USE_PG) {
    loadOrdersJson();
    loadPayoutsJson();
    console.log(`Gateway using JSON storage (${DATA_FILE}, ${PAYOUTS_FILE})`);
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
  `);

  const [oRes, pRes] = await Promise.all([
    pool.query("SELECT order_id, payload FROM gateway_orders"),
    pool.query("SELECT payout_id, payload FROM gateway_payouts")
  ]);

  for (const row of oRes.rows) {
    if (row.order_id && row.payload) orders.set(row.order_id, row.payload);
  }
  for (const row of pRes.rows) {
    if (row.payout_id && row.payload) payouts.set(row.payout_id, row.payload);
  }
  console.log(`Gateway loaded ${orders.size} orders and ${payouts.size} payouts from PostgreSQL`);
}

async function persistOrder(order) {
  if (!order?.order_id) return;
  orders.set(order.order_id, order);
  if (!USE_PG) {
    saveOrdersJson();
    return;
  }
  try {
    await pool.query(
      `INSERT INTO gateway_orders (order_id, payload, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (order_id) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
      [order.order_id, JSON.stringify(order)]
    );
  } catch (err) {
    console.error("Failed to persist order to Postgres:", err.message);
  }
}

async function persistPayout(payout) {
  if (!payout?.payout_id) return;
  payouts.set(payout.payout_id, payout);
  if (!USE_PG) {
    savePayoutsJson();
    return;
  }
  try {
    await pool.query(
      `INSERT INTO gateway_payouts (payout_id, payload, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (payout_id) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()`,
      [payout.payout_id, JSON.stringify(payout)]
    );
  } catch (err) {
    console.error("Failed to persist payout to Postgres:", err.message);
  }
}

function getRequestBaseUrl(req) {
  if (!req) return DEFAULT_GATEWAY_URL;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https")
    .split(",")[0]
    .trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").trim();
  if (host) return `${proto}://${host}`.replace(/\/+$/, "");
  return DEFAULT_GATEWAY_URL;
}

function signHmacPayload(payload, secret) {
  if (!secret) return "";
  const keys = Object.keys(payload)
    .filter((key) => key !== "sign" && payload[key] !== undefined && payload[key] !== null)
    .sort();
  const baseString = keys
    .map((key) => {
      const val = payload[key];
      return `${key}=${typeof val === "object" ? JSON.stringify(val) : val}`;
    })
    .join("&");
  return crypto.createHmac("sha256", secret).update(baseString).digest("hex");
}

function buildUwinpaySigningString(params) {
  const keys = Object.keys(params || {})
    .filter((k) => {
      if (k === "sign") return false;
      const v = params[k];
      return v !== undefined && v !== null && String(v).trim() !== "";
    })
    .sort();

  return keys
    .map((k) => {
      const v = params[k];
      const strVal = typeof v === "object" ? JSON.stringify(v) : String(v);
      return `${k}=${strVal}`;
    })
    .join("&");
}

function signUwinpayParams(params) {
  if (!UWINPAY_PRIVATE_KEY) return "";
  const signingString = buildUwinpaySigningString(params);
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingString, "utf8");
  signer.end();
  return signer.sign(UWINPAY_PRIVATE_KEY, "base64");
}

function verifyUwinpaySignature(payload) {
  if (!UWINPAY_PUBLIC_KEY || !payload?.sign) {
    return { verified: false, skipped: !UWINPAY_PUBLIC_KEY };
  }
  try {
    const signingString = buildUwinpaySigningString(payload);
    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(signingString, "utf8");
    verifier.end();
    const ok = verifier.verify(UWINPAY_PUBLIC_KEY, String(payload.sign).trim(), "base64");
    return { verified: ok, skipped: false };
  } catch (err) {
    return { verified: false, skipped: false, error: err.message };
  }
}

function parseUwinpayExtraAndUpi(referenceStr, extraStr, dataObj = {}) {
  let extraObj = {};
  let rawExtra = extraStr;
  for (let i = 0; i < 3; i++) {
    if (typeof rawExtra === "string" && rawExtra.trim()) {
      try {
        const parsed = JSON.parse(rawExtra);
        if (typeof parsed === "string") {
          rawExtra = parsed;
          continue;
        }
        if (parsed && typeof parsed === "object") {
          extraObj = parsed;
          break;
        }
      } catch (_) {
        break;
      }
    } else if (rawExtra && typeof rawExtra === "object") {
      extraObj = rawExtra;
      break;
    }
  }

  const ref = String(referenceStr || "").trim();
  const paytmUrl = String(
    extraObj.paytm || extraObj.paytm_url || extraObj.paytmLink || dataObj.paytm_url || ""
  ).trim();
  const phonepeUrl = String(
    extraObj.phonepe || extraObj.phonepe_url || extraObj.phonepeLink || dataObj.phonepe_url || ""
  ).trim();
  const gpayUrl = String(
    extraObj.gpay ||
      extraObj.gpay_url ||
      extraObj.googlepay ||
      extraObj.google_pay ||
      dataObj.gpay_url ||
      ""
  ).trim();
  const upiIntent = ref.startsWith("upi://")
    ? ref
    : String(
        extraObj.upi_intent ||
          extraObj.upi_url ||
          extraObj.upi ||
          dataObj.upi_intent ||
          ""
      ).trim();

  let parsedVpa = String(
    extraObj.upi_id || extraObj.vpa || dataObj.upi_id || dataObj.vpa || ""
  ).trim();

  if (!parsedVpa && upiIntent) {
    try {
      const u = new URL(upiIntent);
      parsedVpa = String(u.searchParams.get("pa") || "").trim();
    } catch (_) {
      const m = upiIntent.match(/[?&]pa=([^&]+)/i);
      if (m) parsedVpa = decodeURIComponent(m[1]).trim();
    }
  }

  return {
    upi_intent: upiIntent,
    upi_vpa: parsedVpa,
    paytm_url: paytmUrl,
    phonepe_url: phonepeUrl,
    gpay_url: gpayUrl,
    extra_parsed: extraObj
  };
}

function toAndroidIntent(url, pkg, fallbackUrl) {
  const raw = String(url || "").trim();
  if (!raw) return "";
  if (raw.startsWith("intent://")) return raw;
  if (!raw.startsWith("upi://")) return raw;
  const rest = raw.slice("upi://".length);
  const pkgPart = pkg ? `package=${pkg};` : "";
  const fbPart = fallbackUrl
    ? `S.browser_fallback_url=${encodeURIComponent(fallbackUrl)};`
    : "";
  return `intent://${rest}#Intent;scheme=upi;${pkgPart}${fbPart}end`;
}

async function resolvePaymentOption(merchantId = "MERCH_DEFAULT", slotId = "") {
  try {
    const origin = getWebhookOrigin();
    const qs = new URLSearchParams({
      merchant_id: String(merchantId || "MERCH_DEFAULT"),
      ...(slotId ? { slot_id: String(slotId) } : {})
    });
    const resp = await fetchWithTimeout(`${origin}/api/payment-options?${qs.toString()}`, {}, 4000);
    if (resp.ok) {
      const data = await resp.json();
      if (data?.ok && data.selected) {
        return {
          slot_id: data.selected.slot_id || "FALLBACK",
          type: data.selected.type || "STATIC_UPI",
          upi_id: String(data.selected.upi_id || "").trim(),
          qr_url: String(data.selected.qr_url || "").trim()
        };
      }
    }
  } catch (err) {
    console.warn("Could not fetch payment option from webhook service:", err.message);
  }
  return { slot_id: "FALLBACK", type: "STATIC_UPI", upi_id: "", qr_url: "" };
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
  const resolvedIp = normalizeIpv4(customerIp);

  const debugInfo = {
    requestUrl,
    hasMerchantCode: Boolean(UWINPAY_MERCHANT_CODE),
    merchantCode: UWINPAY_MERCHANT_CODE || "",
    hasPrivateKey: Boolean(UWINPAY_PRIVATE_KEY),
    accountType: UWINPAY_ACCOUNT_TYPE,
    customerIp: resolvedIp,
    httpStatus: null,
    uwinpayResponse: null,
    errorMessage: null
  };

  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    debugInfo.errorMessage = "Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY";
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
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
    customer_ip: resolvedIp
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

  debugInfo.httpStatus = resp.status;
  const rawText = await resp.text();
  let data = {};
  try {
    data = rawText ? JSON.parse(rawText) : {};
    debugInfo.uwinpayResponse = data;
  } catch (_) {
    debugInfo.uwinpayResponse = rawText.slice(0, 500);
    debugInfo.errorMessage = `Non-JSON UwinPay response (HTTP ${resp.status}): ${rawText.slice(0, 250)}`;
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  const codeNum = data?.code !== undefined ? Number(data.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0)) {
    debugInfo.errorMessage =
      data?.message || data?.msg || `UwinPay rejected request (HTTP ${resp.status}, code ${data?.code})`;
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  const d = data?.data || data || {};
  const parsed = parseUwinpayExtraAndUpi(d?.reference, d?.extra, d);
  const paymentUrl = String(
    d?.pay_link || d?.payUrl || d?.pay_url || d?.checkout_url || d?.url || parsed.upi_intent || ""
  ).trim();

  if (!paymentUrl) {
    debugInfo.errorMessage = "UwinPay returned success code without a payment URL field";
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  return {
    external_order_no: String(d?.order_no || d?.orderNo || orderId),
    external_amount: d?.amount !== undefined && d?.amount !== null ? String(d.amount).trim() : "",
    payment_url: paymentUrl,
    reference: String(d?.reference || "").trim(),
    upi_intent: parsed.upi_intent,
    upi_vpa: parsed.upi_vpa,
    paytm_url: parsed.paytm_url,
    phonepe_url: parsed.phonepe_url,
    gpay_url: parsed.gpay_url,
    extra_parsed: parsed.extra_parsed,
    debug: debugInfo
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

  const requestUrl = resolveUwinpayEndpoint(UWINPAY_QUERY_PATH);
  const resp = await fetchWithTimeout(
    requestUrl,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    8000
  );
  const data = await resp.json().catch(() => ({}));
  const codeNum = data?.code !== undefined ? Number(data.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !data?.data) return null;
  return data.data;
}

async function initiateUwinpayPayout(payout, baseUrl) {
  const requestUrl = resolveUwinpayEndpoint(UWINPAY_PAYOUT_PATH);
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error("Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY for UwinPay payout");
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
    requestUrl,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    12000
  );

  const rawText = await resp.text();
  let parsed = {};
  try {
    parsed = rawText ? JSON.parse(rawText) : {};
  } catch (_) {
    const err = new Error(`Non-JSON UwinPay payout response (HTTP ${resp.status}): ${rawText.slice(0, 250)}`);
    err.provider_response = rawText.slice(0, 500);
    throw err;
  }

  const codeNum = parsed?.code !== undefined ? Number(parsed.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0)) {
    const err = new Error(
      parsed?.message || parsed?.msg || `UwinPay payout rejected (HTTP ${resp.status}, code ${parsed?.code})`
    );
    err.provider_response = parsed;
    throw err;
  }

  const d = parsed?.data || parsed || {};
  return {
    status: mapUwinpayPayoutStatus(d?.status, d?.is_reverse),
    external_order_no: String(d?.order_no || d?.orderNo || "").trim(),
    utr: String(d?.identifier || d?.utr || d?.rrn || "").trim(),
    provider_response: parsed
  };
}

async function queryUwinpayPayout(payout) {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) return null;
  const requestUrl = resolveUwinpayEndpoint(UWINPAY_PAYOUT_QUERY_PATH);
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE,
    merchant_order_no: payout.merchant_order_no
  };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const resp = await fetchWithTimeout(
    requestUrl,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    8000
  );
  const json = await resp.json().catch(() => ({}));
  const codeNum = json?.code !== undefined ? Number(json.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !json?.data) return null;
  return json.data;
}

async function queryUwinpayBalance() {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error(
      `Missing UWINPAY_MERCHANT_CODE or valid UWINPAY_PRIVATE_KEY (${privateKeyResult.error || "invalid"})`
    );
  }
  const requestUrl = resolveUwinpayEndpoint(UWINPAY_BALANCE_PATH);
  const reqPayload = { merchant_code: UWINPAY_MERCHANT_CODE };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const resp = await fetchWithTimeout(
    requestUrl,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reqPayload)
    },
    8000
  );
  const rawText = await resp.text();
  let json = {};
  try {
    json = rawText ? JSON.parse(rawText) : {};
  } catch (_) {
    throw new Error(`UwinPay balance non-JSON (HTTP ${resp.status}): ${rawText.slice(0, 200)}`);
  }

  const codeNum = json?.code !== undefined ? Number(json.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !json?.data) {
    throw new Error(
      `UwinPay balance failed (HTTP ${resp.status}, code ${json?.code}): ${json?.message || json?.msg || rawText.slice(0, 200)}`
    );
  }
  return json.data;
}

async function dispatchWebhook(order) {
  const targetUrl = order.notify_url || DEFAULT_WEBHOOK_URL;
  if (!targetUrl) return { sent: false, reason: "missing_notify_url" };

  const webhookPayload = {
    order_id: order.order_id,
    merchant_id: order.merchant_id || "MERCH_DEFAULT",
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    status: order.status,
    utr: order.utr || ""
  };
  if (WEBHOOK_SECRET) webhookPayload.sign = signHmacPayload(webhookPayload, WEBHOOK_SECRET);

  try {
    const resp = await fetchWithTimeout(
      targetUrl,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(webhookPayload)
      },
      8000
    );
    const text = await resp.text();
    return { sent: true, status: resp.status, body: text };
  } catch (err) {
    return { sent: false, error: err.message };
  }
}

async function dispatchPayoutWebhook(payout) {
  const targetUrl = payout.notify_url || DEFAULT_PAYOUT_WEBHOOK_URL;
  if (!targetUrl) return { sent: false, reason: "missing_notify_url" };

  const webhookPayload = {
    event: "payout.status",
    merchant_id: String(payout.merchant_id || "MERCH_DEFAULT").trim(),
    payout_id: payout.payout_id,
    external_order_no: payout.external_order_no || "",
    merchant_order_no: payout.merchant_order_no,
    merchant_order_id: payout.merchant_order_id,
    account_type: payout.account_type,
    account_code: payout.account_code,
    account_number: payout.account_number,
    amount: payout.amount,
    fee: payout.fee || "",
    status: payout.status,
    is_reverse: payout.is_reverse || 0,
    error_message: payout.error_message || "",
    utr: payout.utr || ""
  };
  if (WEBHOOK_SECRET) webhookPayload.sign = signHmacPayload(webhookPayload, WEBHOOK_SECRET);

  try {
    const resp = await fetchWithTimeout(
      targetUrl,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(webhookPayload)
      },
      8000
    );
    const text = await resp.text();
    return { sent: true, status: resp.status, body: text };
  } catch (err) {
    return { sent: false, error: err.message };
  }
}

async function createOrderRecord({
  amount,
  merchant_order_id,
  merchant_id,
  slot_id,
  note,
  notify_url,
  upi_vpa,
  name,
  mobile,
  email,
  customer_ip,
  baseUrl
}) {
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) return null;

  const orderId = `NP${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
  const merchantOrderId =
    typeof merchant_order_id === "string" && merchant_order_id.trim()
      ? merchant_order_id.trim()
      : orderId;
  const orderNote = typeof note === "string" && note.trim() ? note.trim() : `Order ${orderId}`;
  const webhookTarget =
    typeof notify_url === "string" && notify_url.trim()
      ? notify_url.trim()
      : DEFAULT_WEBHOOK_URL;

  const gatewayOrigin = (baseUrl || DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
  const defaultCheckoutUrl = `${gatewayOrigin}/pay?order_id=${encodeURIComponent(orderId)}`;
  const amountStr = numericAmount.toFixed(2);

  const shouldUseUwinpay =
    EXTERNAL_REDIRECT_DIRECT || Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY);

  let ext = null;
  let uwinpayDebug = null;
  let fallbackReason = "";

  if (shouldUseUwinpay) {
    try {
      ext = await createUwinpayOrder({
        orderId,
        amountStr,
        note: orderNote,
        notifyUrl: `${gatewayOrigin}/api/external/payin-webhook`,
        returnUrl: defaultCheckoutUrl,
        payer: { name, mobile, email },
        customerIp: customer_ip
      });
      uwinpayDebug = ext?.debug || null;
    } catch (err) {
      uwinpayDebug = err?.debug || { errorMessage: err.message };
      fallbackReason = err.message || "UwinPay unavailable";
      console.error("UWINPAY_PAYIN_DEBUG", orderId, JSON.stringify(uwinpayDebug));
      if (!ALLOW_UWINPAY_FALLBACK) {
        err.debug = uwinpayDebug;
        throw err;
      }
    }
  }

  const pickedOption = ext
    ? { slot_id: "UWINPAY", type: "DYNAMIC_QR", upi_id: ext.upi_vpa || "", qr_url: "" }
    : await resolvePaymentOption(merchant_id, slot_id);

  const vpa =
    typeof upi_vpa === "string" && upi_vpa.trim()
      ? upi_vpa.trim()
      : pickedOption.upi_id || DEFAULT_UPI_ID;

  const checkoutUrl =
    EXTERNAL_REDIRECT_DIRECT && ext?.payment_url ? ext.payment_url : defaultCheckoutUrl;

  const order = {
    order_id: orderId,
    external_order_no: ext?.external_order_no || "",
    external_amount: ext?.external_amount || "",
    external_payment_url: ext?.payment_url || "",
    external_reference: ext?.reference || "",
    external_upi_intent: ext?.upi_intent || "",
    paytm_url: ext?.paytm_url || "",
    phonepe_url: ext?.phonepe_url || "",
    gpay_url: ext?.gpay_url || "",
    merchant_id: String(merchant_id || "MERCH_DEFAULT").trim(),
    merchant_order_id: merchantOrderId,
    amount: amountStr,
    note: orderNote,
    upi_vpa: vpa,
    qr_url: pickedOption.qr_url || "",
    payment_type: pickedOption.type || "DYNAMIC_QR",
    payment_slot: pickedOption.slot_id || (ext ? "UWINPAY" : "FALLBACK"),
    fallback_reason: fallbackReason,
    checkout_url: checkoutUrl,
    notify_url: webhookTarget,
    status: "PENDING",
    utr: "",
    submitted_utr: "",
    paid_webhook_dispatched: false,
    uwinpay_debug: uwinpayDebug
  };

  await persistOrder(order);
  return order;
}

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    storageEngine: USE_PG ? "postgresql" : "json_file",
    hasSecret: Boolean(WEBHOOK_SECRET),
    uwinpayEnabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    externalRedirectDirect: EXTERNAL_REDIRECT_DIRECT,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayPayinPath: UWINPAY_PAYIN_PATH,
    uwinpayPayoutPath: UWINPAY_PAYOUT_PATH,
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
    gatewayUrl: getRequestBaseUrl(req),
    webhookUrl: DEFAULT_WEBHOOK_URL,
    ordersCount: orders.size,
    payoutsCount: payouts.size
  });
});

app.get("/api/debug/outbound-ip", async (_req, res) => {
  try {
    const r = await fetchWithTimeout("https://api.ipify.org?format=json", {}, 6000);
    const data = await r.json();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/debug/uwinpay-config", (_req, res) => {
  res.json({
    storageEngine: USE_PG ? "postgresql" : "json_file",
    databaseUrlConfigured: USE_PG,
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayPayinPath: UWINPAY_PAYIN_PATH,
    uwinpayQueryPath: UWINPAY_QUERY_PATH,
    uwinpayPayoutEndpoint: resolveUwinpayEndpoint(UWINPAY_PAYOUT_PATH),
    uwinpayPayoutQueryEndpoint: resolveUwinpayEndpoint(UWINPAY_PAYOUT_QUERY_PATH),
    uwinpayBalanceEndpoint: resolveUwinpayEndpoint(UWINPAY_BALANCE_PATH),
    uwinpayMerchantCode: UWINPAY_MERCHANT_CODE,
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
    externalRedirectDirect: EXTERNAL_REDIRECT_DIRECT,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    enforceCallbackSig: ENFORCE_UWINPAY_CALLBACK_SIG,
    hasPrivateKey: Boolean(UWINPAY_PRIVATE_KEY),
    hasPublicKey: Boolean(UWINPAY_PUBLIC_KEY),
    rawPrivateKeyLength: UWINPAY_PRIVATE_KEY_RAW.length,
    rawPublicKeyLength: UWINPAY_PUBLIC_KEY_RAW.length,
    privateKeyError: privateKeyResult.error || null,
    publicKeyError: publicKeyResult.error || null
  });
});

app.get("/api/payout/balance", async (_req, res) => {
  try {
    const data = await queryUwinpayBalance();
    return res.json({ code: 200, data });
  } catch (err) {
    return res.status(502).json({ code: 502, message: err.message || "Failed to fetch balance" });
  }
});

app.post("/api/payout/create", async (req, res) => {
  try {
    const body = req.body || {};
    const check = validateBankPayoutInput({
      account_number: body.account_number || body.account_no || body.bank_account,
      account_code: body.account_code || body.ifsc || body.ifsc_code,
      amount: body.amount
    });
    if (!check.ok) return res.status(400).json({ code: 400, message: check.error });

    const payoutId = `PO${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
    const merchantOrderNo =
      typeof (body.merchant_order_no || body.merchant_order_id) === "string" &&
      String(body.merchant_order_no || body.merchant_order_id).trim()
        ? String(body.merchant_order_no || body.merchant_order_id).trim()
        : payoutId;

    const forwardedIp = normalizeIpv4(
      body.customer_ip || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || ""
    );

    const payout = {
      payout_id: payoutId,
      external_order_no: "",
      merchant_id: String(body.merchant_id || "MERCH_DEFAULT").trim(),
      merchant_order_no: merchantOrderNo,
      merchant_order_id: merchantOrderNo,
      account_type: "IFSC",
      account_code: check.account_code,
      account_number: check.account_number,
      amount: check.amount,
      fee: "",
      beneficiary_name: String(body.name || body.beneficiary_name || "Beneficiary").trim(),
      mobile: String(body.mobile || "9999999999").trim(),
      email: String(body.email || "payout@novopay.local").trim(),
      remarks: String(body.description || body.remarks || body.note || `Payout ${payoutId}`).slice(0, 80),
      customer_ip: forwardedIp,
      notify_url:
        typeof body.notify_url === "string" && body.notify_url.trim()
          ? body.notify_url.trim()
          : DEFAULT_PAYOUT_WEBHOOK_URL,
      status: "PENDING",
      is_reverse: 0,
      error_message: "",
      utr: "",
      provider_response: null,
      created_at: new Date().toISOString()
    };

    const providerResult = await initiateUwinpayPayout(payout, getRequestBaseUrl(req));
    payout.status = providerResult.status;
    payout.external_order_no = providerResult.external_order_no;
    if (providerResult.utr) payout.utr = providerResult.utr;
    payout.provider_response = providerResult.provider_response;
    payout.updated_at = new Date().toISOString();

    await persistPayout(payout);
    return res.json({ code: 200, data: payout });
  } catch (err) {
    return res.status(502).json({
      code: 502,
      message: err.message || "Payout creation failed",
      provider_response: err?.provider_response || null
    });
  }
});

app.get("/api/payout/:payoutId", async (req, res) => {
  const key = String(req.params.payoutId || "").trim();
  const payout =
    payouts.get(key) ||
    Array.from(payouts.values()).find(
      (p) => p.merchant_order_no === key || p.external_order_no === key
    );

  if (!payout) return res.status(404).json({ code: 404, message: "Payout not found" });

  if (["PENDING", "PROCESSING"].includes(String(payout.status).toUpperCase())) {
    try {
      const qData = await queryUwinpayPayout(payout);
      if (qData) {
        if (qData.order_no) payout.external_order_no = String(qData.order_no).trim();
        if (qData.fee) payout.fee = String(qData.fee).trim();
        if (qData.is_reverse !== undefined) payout.is_reverse = Number(qData.is_reverse);
        payout.status = mapUwinpayPayoutStatus(qData.status, qData.is_reverse);
        if (qData.identifier || qData.utr) payout.utr = String(qData.identifier || qData.utr).trim();
        payout.updated_at = new Date().toISOString();
        await persistPayout(payout);
      }
    } catch (_) {}
  }

  return res.json({ code: 200, data: payout });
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
        (p) =>
          p.merchant_order_no === refId ||
          (body.order_no && p.external_order_no === String(body.order_no))
      );

    if (!payout) return res.status(404).send("payout_not_found");

    if (body.order_no) payout.external_order_no = String(body.order_no).trim();
    if (body.fee !== undefined) payout.fee = String(body.fee).trim();
    if (body.is_reverse !== undefined) payout.is_reverse = Number(body.is_reverse);
    if (body.error_message !== undefined) payout.error_message = String(body.error_message);
    if (body.account_code) payout.account_code = String(body.account_code).toUpperCase().trim();

    payout.status = mapUwinpayPayoutStatus(body.status, body.is_reverse);
    const utr = String(body.identifier || body.utr || "").trim();
    if (utr) payout.utr = utr;
    payout.updated_at = new Date().toISOString();
    await persistPayout(payout);

    await dispatchPayoutWebhook(payout);
    return res.status(200).send("ok");
  } catch (err) {
    console.error("Payout callback error:", err);
    return res.status(500).send("error");
  }
});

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
      Array.from(orders.values()).find(
        (o) => body.order_no && o.external_order_no === String(body.order_no)
      );

    if (!order) return res.status(404).send("order_not_found");

    const mappedStatus = mapUwinpayPayinStatus(body.status);
    const utr = String(body.identifier || body.utr || "").trim();
    if (utr) order.utr = utr;

    const shouldDispatch = mappedStatus === "PAID" && !order.paid_webhook_dispatched;
    if (mappedStatus === "PAID") {
      order.status = "PAID";
      order.paid_webhook_dispatched = true;
    } else if (mappedStatus === "FAILED" && order.status !== "PAID") {
      order.status = "FAILED";
    }

    await persistOrder(order);
    if (shouldDispatch) {
      await dispatchWebhook(order);
    }
    return res.status(200).send("ok");
  } catch (err) {
    console.error("UwinPay callback error:", err);
    return res.status(500).send("error");
  }
});

app.post("/api/h2h/create-order", async (req, res) => {
  try {
    const forwardedIp = String(
      req.body?.customer_ip || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || ""
    )
      .split(",")[0]
      .trim();

    const order = await createOrderRecord({
      ...(req.body || {}),
      customer_ip: forwardedIp,
      baseUrl: getRequestBaseUrl(req)
    });
    if (!order) return res.status(400).json({ code: 400, message: "Invalid amount" });
    return res.json({ code: 200, data: order });
  } catch (err) {
    return res.status(502).json({
      code: 502,
      message: err.message || "Order creation failed",
      uwinpay_debug: err?.debug || null
    });
  }
});

app.get("/test-create", async (req, res) => {
  try {
    const amount = req.query.amount || "100";
    const forwardedIp = String(
      req.query.customer_ip || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || ""
    )
      .split(",")[0]
      .trim();

    const order = await createOrderRecord({
      amount,
      merchant_id: req.query.merchant_id || "MERCH_DEFAULT",
      slot_id: req.query.slot_id || "",
      name: req.query.name || "Player",
      mobile: req.query.mobile || "9999999999",
      email: req.query.email || "player@novopay.local",
      customer_ip: forwardedIp,
      baseUrl: getRequestBaseUrl(req)
    });
    if (!order) return res.status(400).send("Invalid amount");
    return res.redirect(order.checkout_url);
  } catch (err) {
    return res.status(502).json({
      code: 502,
      message: err.message || "Failed to create test order",
      uwinpay_debug: err?.debug || null
    });
  }
});

app.get("/api/h2h/order/:orderId", async (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) return res.status(404).json({ code: 404, message: "Order not found" });

  if (order.status === "PENDING") {
    if (order.payment_slot === "UWINPAY") {
      try {
        const qData = await queryUwinpayOrder(order);
        if (qData && mapUwinpayPayinStatus(qData.status) === "PAID") {
          order.status = "PAID";
          if (qData.identifier) order.utr = String(qData.identifier);
          const shouldDispatch = !order.paid_webhook_dispatched;
          order.paid_webhook_dispatched = true;
          await persistOrder(order);
          if (shouldDispatch) await dispatchWebhook(order);
        }
      } catch (_) {}
    }

    if (order.status === "PENDING") {
      await syncOrderStatusFromWebhook(order);
    }
  }

  return res.json({ code: 200, data: order });
});

app.post("/api/orders/:orderId/utr", async (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const order = orders.get(orderId);
  if (!order) return res.status(404).json({ ok: false, error: "Order not found" });
  if (!utr) return res.json({ ok: true, skipped: true, message: "UTR is optional" });
  order.submitted_utr = utr;
  if (!order.utr) order.utr = utr;
  await persistOrder(order);
  return res.json({ ok: true, order_id: orderId, utr });
});

app.get("/pay", async (req, res) => {
  const orderId = String(req.query.order_id || "").trim();
  const order = orderId ? orders.get(orderId) : null;

  if (!order) {
    return res.status(404).type("html").send(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" /><title>Order Not Found</title></head>
<body style="font-family:system-ui,sans-serif;background:#f2f4f8;color:#1f2937;padding:24px;">
  <h2>Order Not Found</h2>
  <p style="color:#6b7280;">No order found for ID: <code>${escapeHtmlAttr(orderId || "(missing)")}</code></p>
</body>
</html>`);
  }

  if (String(order.status || "PENDING").toUpperCase() === "PENDING") {
    await syncOrderStatusFromWebhook(order);
  }

  const amountStr = Number(order.amount || 0).toFixed(2);
  const extAmountStr = order.external_amount ? Number(order.external_amount).toFixed(2) : "";
  const vpa = order.upi_vpa || DEFAULT_UPI_ID;
  const upiQuery = new URLSearchParams({
    pa: vpa,
    pn: MERCHANT_DISPLAY_NAME,
    tr: order.order_id,
    tn: `Order ${order.order_id}`,
    am: extAmountStr || amountStr,
    cu: "INR"
  }).toString();

  const externalPaymentUrl = String(order.external_payment_url || "").trim();
  const isHttpCheckout = /^https?:\/\//i.test(externalPaymentUrl);
  const safeExternalUrl = escapeHtmlAttr(externalPaymentUrl);
  const fallbackIntent = order.external_upi_intent || `upi://pay?${upiQuery}`;

  const rawPaytm = order.paytm_url || (order.external_upi_intent ? toAndroidIntent(order.external_upi_intent, "net.one97.paytm", externalPaymentUrl) : `paytmmp://pay?${upiQuery}`);
  const rawPhonepe = order.phonepe_url || (order.external_upi_intent ? toAndroidIntent(order.external_upi_intent, "com.phonepe.app", externalPaymentUrl) : `phonepe://pay?${upiQuery}`);
  const rawGpay = order.gpay_url || (order.external_upi_intent ? toAndroidIntent(order.external_upi_intent, "com.google.android.apps.nbu.paisa.user", externalPaymentUrl) : `tez://upi/pay?${upiQuery}`);
  const rawOther = order.external_upi_intent || `upi://pay?${upiQuery}`;

  const hasDirectUpi = Boolean(
    order.external_upi_intent || order.paytm_url || order.phonepe_url || order.gpay_url
  );

  const statusUpper = String(order.status || "PENDING").toUpperCase();
  const isPaid = statusUpper === "PAID" || statusUpper === "SUCCESS";
  const badgeClass = isPaid
    ? "badge-paid"
    : statusUpper === "FAILED" || statusUpper === "EXPIRED"
      ? "badge-failed"
      : "badge-pending";

  const paymentBodyHtml = hasDirectUpi
    ? `
      <div class="method-title">Choose a payment method to pay</div>
      <div class="grid">
        <button class="upi-btn" type="button" onclick="openUpi('paytm')"><span style="color:#002e6e;">Paytm</span><span>&gt;</span></button>
        <button class="upi-btn" type="button" onclick="openUpi('phonepe')"><span style="color:#5f259f;">PhonePe</span><span>&gt;</span></button>
        <button class="upi-btn" type="button" onclick="openUpi('gpay')"><span style="color:#1a73e8;">G Pay</span><span>&gt;</span></button>
        <button class="upi-btn" type="button" onclick="openUpi('other')"><span>Any UPI</span><span>&gt;</span></button>
      </div>
      ${
        extAmountStr && extAmountStr !== amountStr
          ? `<div style="margin-top:10px;font-size:12px;color:#b45309;text-align:center;">Provider payable amount: ₹ ${escapeHtmlAttr(extAmountStr)}</div>`
          : ""
      }
    `
    : isHttpCheckout
      ? `
        <div class="method-title">UPI deeplink not returned for this order</div>
        <a href="${safeExternalUrl}" target="_blank" rel="noopener noreferrer"
           style="display:block;text-align:center;background:#4a73f3;color:#fff;padding:14px 16px;border-radius:12px;text-decoration:none;font-weight:600;">
          Open Payment Link
        </a>
        ${
          extAmountStr && extAmountStr !== amountStr
            ? `<div style="margin-top:10px;font-size:12px;color:#b45309;text-align:center;">Provider payable amount: ₹ ${escapeHtmlAttr(extAmountStr)}</div>`
            : ""
        }
      `
      : `
        <div class="method-title">Choose a payment method to pay</div>
        <div class="grid">
          <button class="upi-btn" type="button" onclick="openUpi('paytm')"><span style="color:#002e6e;">Paytm</span><span>&gt;</span></button>
          <button class="upi-btn" type="button" onclick="openUpi('phonepe')"><span style="color:#5f259f;">PhonePe</span><span>&gt;</span></button>
          <button class="upi-btn" type="button" onclick="openUpi('gpay')"><span style="color:#1a73e8;">G Pay</span><span>&gt;</span></button>
          <button class="upi-btn" type="button" onclick="openUpi('other')"><span>Any UPI</span><span>&gt;</span></button>
        </div>
      `;

  return res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { background: #f2f4f8; color: #1f2937; min-height: 100vh; }
    .topbar { background: #4a73f3; color: #fff; text-align: center; padding: 16px; font-size: 20px; font-weight: 600; }
    .container { max-width: 440px; margin: 16px auto; padding: 0 14px; display: flex; flex-direction: column; gap: 16px; }
    .card { background: #fff; border-radius: 14px; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); }
    .amount-label { color: #6b7280; font-size: 14px; margin-bottom: 6px; }
    .amount-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px; }
    .amount { color: #2b67c4; font-size: 32px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .badge { padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.4px; }
    .badge-pending { background: #fef3c7; color: #92400e; }
    .badge-paid { background: #d1fae5; color: #065f46; }
    .badge-failed { background: #fee2e2; color: #991b1b; }
    .order-id { color: #4b5563; font-size: 13px; word-break: break-all; }
    .method-title { color: #6b7280; font-size: 15px; margin-bottom: 16px; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .upi-btn {
      display: flex; align-items: center; justify-content: space-between;
      background: #fff; border: 1px solid #e5e7eb; border-radius: 12px;
      padding: 14px 12px; color: #111827; font-weight: 600; font-size: 15px; cursor: pointer;
    }
    .upi-btn:active { transform: scale(0.98); border-color: #4a73f3; }
    .divider { border: none; border-top: 2px dashed #fda4af; margin: 18px 0 12px; }
    .divider-blue { border: none; border-top: 2px dashed #93c5fd; margin-top: 12px; }
    .notes { color: #dc2626; font-size: 13.5px; font-style: italic; line-height: 1.6; padding-left: 16px; }
    .status-banner { display: ${isPaid ? "block" : "none"}; text-align: center; padding: 24px 16px; }
    .poll-note { text-align: center; font-size: 12px; color: #6b7280; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="topbar">Payment</div>
  <div class="container">
    <div class="card">
      <div class="amount-label">Amount Payable</div>
      <div class="amount-row">
        <div class="amount">₹ ${amountStr}</div>
        <span class="badge ${badgeClass}" id="statusBadge">${statusUpper}</span>
      </div>
      <div class="order-id">Order ID: ${escapeHtmlAttr(order.order_id)}</div>
    </div>

    <div class="card" id="methodsCard" style="display:${isPaid ? "none" : "block"};">
      ${paymentBodyHtml}
      <hr class="divider" />
      <ol class="notes">
        <li>Please make sure you have installed the app</li>
        <li>Don't pay for the same link repeatedly</li>
      </ol>
      <hr class="divider-blue" />
      <div class="poll-note" id="pollNote">Waiting for payment confirmation...</div>
    </div>

    <div class="card status-banner" id="paidCard">
      <h2 style="color:#059669; margin-bottom:6px;">Payment Confirmed</h2>
      <p id="paidDetails" style="color:#6b7280; font-size:14px;">${escapeHtmlAttr(order.utr ? `UTR: ${order.utr}` : "Your payment has been received successfully.")}</p>
    </div>
  </div>

  <script>
    const orderId = ${JSON.stringify(order.order_id)};
    const urls = {
      paytm: ${JSON.stringify(rawPaytm)},
      phonepe: ${JSON.stringify(rawPhonepe)},
      gpay: ${JSON.stringify(rawGpay)},
      other: ${JSON.stringify(rawOther)},
      fallbackUpi: ${JSON.stringify(fallbackIntent)}
    };

    function openUpi(app) {
      const target = urls[app] || urls.other || urls.fallbackUpi;
      if (target) window.location.href = target;
    }

    let pollTimer = null;
    async function checkStatus() {
      try {
        const res = await fetch("/api/h2h/order/" + encodeURIComponent(orderId), { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();
        const st = String(data?.data?.status || "").toUpperCase();
        const badge = document.getElementById("statusBadge");

        if (st === "PAID" || st === "SUCCESS") {
          clearInterval(pollTimer);
          badge.textContent = "PAID";
          badge.className = "badge badge-paid";
          document.getElementById("methodsCard").style.display = "none";
          document.getElementById("paidCard").style.display = "block";
          if (data.data.utr) {
            document.getElementById("paidDetails").textContent = "UTR: " + data.data.utr;
          }
        } else if (st === "FAILED" || st === "EXPIRED") {
          clearInterval(pollTimer);
          badge.textContent = st;
          badge.className = "badge badge-failed";
          document.getElementById("pollNote").textContent = "Payment " + st.toLowerCase() + ".";
        }
      } catch (_) {}
    }

    if (!${isPaid}) {
      pollTimer = setInterval(checkStatus, 3000);
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") checkStatus();
      });
      checkStatus();
    }
  </script>
</body>
</html>`);
});

initStorage()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Gateway listening on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Gateway storage initialization failed:", err);
    process.exit(1);
  });