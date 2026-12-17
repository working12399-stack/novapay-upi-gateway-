import crypto from "crypto";
import express from "express";
import fs from "fs";
import path from "path";

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type, x-api-key, Authorization");
  next();
});

const PORT = process.env.PORT || 3000;

// Merchant 900851 keys (can also be overridden via UWINPAY_PRIVATE_KEY / UWINPAY_PUBLIC_KEY env vars)
const PRODUCTION_UWINPAY_PRIVATE_KEY =
  "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDap0dDJaQu/nCMEzwMmK9m8tI1hKlrY2lO/d7LDl5gwU82g9uYcj31qDrHenVuXonOCj+FZfKiviqpe4eaeKg387vqtWGzQCq3Zf9/iEQfvRbVIwpEhXYU2uiZqyOqayafBclTFwYG0Vj/PpD6Ifw6kW6jRvQNrtwMhatikFTSSFe+Fu9+et6vRiqV8UJ9x1YH4i9sxopNrhGOmdoFGSHhDHRGoplzY8BI6K8jfhaA7NdKZxuUTVkoiihNuTpF6GOb5RMacz6sg+FrSPz9A0a7QVxjlHqfKUBQ3VOXBOd3W+gdOJarp6VMFnQzMWLtnZ8A761kqHgmUFo3itEcOR7tAgMBAAECggEAAVCEIyk0xXuOHal38PNyCoJnNR8pDZY5adoo3rulYZuH6GH+jfoR2Uo7oDtiPVmgJnb1Ts4AGW5fP0mY1Rrol/2FIbIZdkRqfVPFp3SgRDiUzI87XpIW1aVDRLk8q6edQdN9FFzNEnlruY0cvgQ6SffZ3G1uxi5I8GJVV3BasjDuTarte4K7ssOA4GJGG2c/7Y/s4NfDppyOOoQg8CVKldSyEPOpRPPCSD1OTwSpB8kC4aUbcyzEODsuov5toVAliGiemoWQPEHKUKiL3q5KkCy0AZWgYHfJ8vYXjZPGjCO+e14r8ci6ff/iFsOa++GODtlYBjET3e5fmytqBxoDAQKBgQDnTS1HiTvxk8Ytu9eQKFG2scUF9p94NRqd1R+wITzntP9lq1OeSuINDWVd8gChFq57c0TlH8X3GIJesEdYzPfLdOWmAwDnhKe3VpXtttU6vUj39AIyWRi1GNQz6TQff5EippkOO5EauoTqE00gYqOfI9Cjx/+1FKpHn2Q2dqvLzQKBgQDyAFtDnL19rY/QvhBH/DZhu5HUftThxUY8cxKPEn4wWLN1fuWUGYtLRi0xy4AGqzDuQbMLY36uFZ32+52odnxjz9UvRh6uVqAEGqMfXsP6y8RLjv92/nwhePvLbUb0NK3HVwK9vut6gG5lUXiQ2JiTvlJzLC/fAJlg3FxnoaC/oQKBgQCK3lAoGeGuaY1bWeLS/xIIQPTMXsRhlGh1iEZtJZd+ebG4pcMfT1Ami/tnCuuLy6VYIt2jPo9JiiKDnQxI6U6AjZ9vK3B4j7FuJoL/ZHzitlA/5fUHq2xlFhIZVJLhsmI9zo4n+GVnCcLREmOE5RPdcNBL9MC2REDznWO6O0drpQKBgQCYKwM4A4HfWdhZgHmKWhvz3la3UD0Z7crZTd44mn9AdTX6xp0jP+Cnp2vZqMVK7DArUKJ9ocVRP4SBffvHpyFWPaQmQqgeJZgenIU/v33p4GEAxdz6/NAe2A0z//WirtEqzBqMJ1W4RLOl/9GY+qkOFZmQlBNR3PWUw1tTSn1ioQKBgEj4lgyqm28NGzunn/DwGwQs1d7zL6K7+2ir0DraOXt7wrf9uy6p8Qg5K98umoQm5u+5P8hC+NBhf7rE0+YtALTfX+Kb6pk7X19qQrJ5iGTv+8LFJ2E/r8Q5kBJMdUcLlkdA/HJm7s0qSrKQT3VYDB4Tgxgr9me2LDjtKlfNjZ9z";

const PRODUCTION_UWINPAY_PUBLIC_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2qdHQyWkLv5wjBM8DJivZvLSNYSpa2NpTv3eyw5eYMFPNoPbmHI99ag6x3p1bl6Jzgo/hWXyor4qqXuHmnioN/O76rVhs0Aqt2X/f4hEH70W1SMKRIV2FNromasjqmsmnwXJUxcGBtFY/z6Q+iH8OpFuo0b0Da7cDIWrYpBU0khXvhbvfnrer0YqlfFCfcdWB+IvbMaKTa4RjpnaBRkh4Qx0RqKZc2PASOivI34WgOzXSmcblE1ZKIooTbk6Rehjm+UTGnM+rIPha0j8/QNGu0FcY5R6nylAUN1TlwTnd1voHTiWq6elTBZ0MzFi7Z2fAO+tZKh4JlBaN4rRHDke7QIDAQAB";

const WEBHOOK_SECRET = (
  process.env.WEBHOOK_SECRET || "48811fcf2ef32dfdc79224cbe9ee4735"
).trim();
const UWINPAY_PRIVATE_KEY_RAW = (
  process.env.UWINPAY_PRIVATE_KEY || PRODUCTION_UWINPAY_PRIVATE_KEY
).trim();
const UWINPAY_PUBLIC_KEY_RAW = (
  process.env.UWINPAY_PUBLIC_KEY || PRODUCTION_UWINPAY_PUBLIC_KEY
).trim();

const MERCHANT_DISPLAY_NAME = (process.env.MERCHANT_NAME || "Payment").trim();
const SUPPORT_EMAIL = (process.env.SUPPORT_EMAIL || "support@novopay.local").trim();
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
  process.env.UWINPAY_BASE_URL || "https://in-v2.uwinpay.com"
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
  process.env.UWINPAY_MERCHANT_CODE || "900851"
).trim();
const UWINPAY_ACCOUNT_TYPE = (
  process.env.UWINPAY_ACCOUNT_TYPE || "UPI/IFSC"
).trim();

// false = user stays on NovoPay's /pay page while UwinPay powers the order behind the scenes
const EXTERNAL_REDIRECT_DIRECT =
  process.env.EXTERNAL_REDIRECT_DIRECT === undefined ||
  String(process.env.EXTERNAL_REDIRECT_DIRECT).trim() === ""
    ? false
    : String(process.env.EXTERNAL_REDIRECT_DIRECT).trim().toLowerCase() === "true";

// Defaults to true so a closed/unavailable UwinPay channel falls back to admin-configured UPI
const ALLOW_UWINPAY_FALLBACK =
  process.env.ALLOW_UWINPAY_FALLBACK === undefined ||
  String(process.env.ALLOW_UWINPAY_FALLBACK).trim() === ""
    ? true
    : String(process.env.ALLOW_UWINPAY_FALLBACK).trim().toLowerCase() === "true";

function normalizePem(keyStr, type) {
  if (!keyStr || keyStr.startsWith("PASTE_")) return "";
  const cleaned = keyStr
    .replace(/-----BEGIN (RSA )?(PRIVATE|PUBLIC) KEY-----/g, "")
    .replace(/-----END (RSA )?(PRIVATE|PUBLIC) KEY-----/g, "")
    .replace(/\\n/g, "")
    .replace(/\s+/g, "")
    .trim();
  if (!cleaned) return "";
  const wrapped = cleaned.match(/.{1,64}/g)?.join("\n") || cleaned;
  return `-----BEGIN ${type}-----\n${wrapped}\n-----END ${type}-----`;
}

const UWINPAY_PRIVATE_KEY = normalizePem(UWINPAY_PRIVATE_KEY_RAW, "PRIVATE KEY");
const UWINPAY_PUBLIC_KEY = normalizePem(UWINPAY_PUBLIC_KEY_RAW, "PUBLIC KEY");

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

function mapUwinpayPayoutStatus(statusVal, isReverseVal = 0) {
  const stNum = Number(statusVal);
  const stStr = String(statusVal || "").toUpperCase();
  const reversed = Number(isReverseVal) === 1;

  if (reversed || ["REVERSED", "REFUNDED"].includes(stStr)) {
    return "REVERSED";
  }
  if (stNum === 2 || ["SUCCESS", "SUCCEEDED", "PAID", "COMPLETED"].includes(stStr)) {
    return "SUCCESS";
  }
  if ([3, 4, 5].includes(stNum) || ["FAILED", "FAIL", "REJECTED", "CANCELLED"].includes(stStr)) {
    return "FAILED";
  }
  if (stNum === 1 || ["PROCESSING", "IN_PROCESS"].includes(stStr)) {
    return "PROCESSING";
  }
  return "PENDING";
}

// Persistent disk friendly paths (e.g. ORDERS_FILE=/var/data/orders.json, PAYOUTS_FILE=/var/data/payouts.json)
const DATA_FILE = path.resolve((process.env.ORDERS_FILE || "./orders.json").trim());
const PAYOUTS_FILE = path.resolve((process.env.PAYOUTS_FILE || "./payouts.json").trim());
const orders = new Map();
const payouts = new Map();

function ensureParentDir(filePath) {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  } catch (_) {}
}

function loadOrders() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) {
        orders.set(key, val);
      }
    }
    console.log(`Loaded ${orders.size} orders from ${DATA_FILE}`);
  } catch (err) {
    console.error("Failed to load orders:", err.message);
  }
}

function saveOrders() {
  try {
    ensureParentDir(DATA_FILE);
    const obj = Object.fromEntries(orders.entries());
    fs.writeFileSync(DATA_FILE, JSON.stringify(obj, null, 2));
  } catch (err) {
    console.error("Failed to save orders:", err.message);
  }
}

function loadPayouts() {
  try {
    if (!fs.existsSync(PAYOUTS_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(PAYOUTS_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) {
        payouts.set(key, val);
      }
    }
    console.log(`Loaded ${payouts.size} payouts from ${PAYOUTS_FILE}`);
  } catch (err) {
    console.error("Failed to load payouts:", err.message);
  }
}

function savePayouts() {
  try {
    ensureParentDir(PAYOUTS_FILE);
    const obj = Object.fromEntries(payouts.entries());
    fs.writeFileSync(PAYOUTS_FILE, JSON.stringify(obj, null, 2));
  } catch (err) {
    console.error("Failed to save payouts:", err.message);
  }
}

loadOrders();
loadPayouts();

function getRequestBaseUrl(req) {
  if (!req) return DEFAULT_GATEWAY_URL;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "https")
    .split(",")[0]
    .trim();
  const host = String(req.headers["x-forwarded-host"] || req.get("host") || "").trim();
  if (host) {
    return `${proto}://${host}`.replace(/\/+$/, "");
  }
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
  if (typeof extraStr === "string" && extraStr.trim()) {
    try {
      const parsed = JSON.parse(extraStr);
      if (parsed && typeof parsed === "object") extraObj = parsed;
    } catch (_) {}
  } else if (extraStr && typeof extraStr === "object") {
    extraObj = extraStr;
  }

  const ref = String(referenceStr || "").trim();
  const paytmUrl = String(extraObj.paytm || extraObj.paytm_url || "").trim();
  const phonepeUrl = String(extraObj.phonepe || extraObj.phonepe_url || "").trim();
  const gpayUrl = String(
    extraObj.gpay || extraObj.gpay_url || extraObj.googlepay || dataObj.gpay_url || ""
  ).trim();
  const upiIntent = ref.startsWith("upi://")
    ? ref
    : String(extraObj.upi_intent || extraObj.upi_url || dataObj.upi_intent || "").trim();

  let parsedVpa = String(
    extraObj.upi_id || extraObj.upi || extraObj.vpa || dataObj.upi_id || dataObj.vpa || ""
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

async function resolvePaymentOption(merchantId = "MERCH_DEFAULT", slotId = "") {
  try {
    const origin = getWebhookOrigin();
    const qs = new URLSearchParams({
      merchant_id: String(merchantId || "MERCH_DEFAULT"),
      ...(slotId ? { slot_id: String(slotId) } : {})
    });
    const resp = await fetch(`${origin}/api/payment-options?${qs.toString()}`);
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

  return {
    slot_id: "FALLBACK",
    type: "STATIC_UPI",
    upi_id: "",
    qr_url: ""
  };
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

  try {
    reqPayload.sign = signUwinpayParams(reqPayload);
  } catch (signErr) {
    debugInfo.errorMessage = `RSA signing failed: ${signErr.message}`;
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  const resp = await fetch(requestUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });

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
      data?.message ||
      data?.msg ||
      `UwinPay rejected request (HTTP ${resp.status}, code ${data?.code})`;
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  const d = data?.data || data || {};
  const parsed = parseUwinpayExtraAndUpi(d?.reference, d?.extra, d);
  const paymentUrl = String(
    d?.pay_link ||
      d?.payUrl ||
      d?.pay_url ||
      d?.checkout_url ||
      d?.url ||
      parsed.upi_intent ||
      ""
  ).trim();

  if (!paymentUrl) {
    debugInfo.errorMessage = "UwinPay returned success code without a payment URL field";
    const err = new Error(debugInfo.errorMessage);
    err.debug = debugInfo;
    throw err;
  }

  return {
    external_order_no: String(d?.order_no || d?.orderNo || orderId),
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
  const resp = await fetch(requestUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });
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

  const resp = await fetch(requestUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });

  const rawText = await resp.text();
  let parsed = {};
  try {
    parsed = rawText ? JSON.parse(rawText) : {};
  } catch (_) {
    const err = new Error(
      `Non-JSON UwinPay payout response (HTTP ${resp.status}): ${rawText.slice(0, 250)}`
    );
    err.provider_response = rawText.slice(0, 500);
    throw err;
  }

  const codeNum = parsed?.code !== undefined ? Number(parsed.code) : undefined;
  if (!resp.ok || (codeNum !== undefined && codeNum !== 200 && codeNum !== 0)) {
    const err = new Error(
      parsed?.message ||
        parsed?.msg ||
        `UwinPay payout rejected (HTTP ${resp.status}, code ${parsed?.code})`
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

  const resp = await fetch(requestUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });
  const json = await resp.json().catch(() => ({}));
  const codeNum = json?.code !== undefined ? Number(json.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !json?.data) return null;
  return json.data;
}

async function queryUwinpayBalance() {
  if (!UWINPAY_MERCHANT_CODE || !UWINPAY_PRIVATE_KEY) {
    throw new Error("Missing UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY");
  }
  const requestUrl = resolveUwinpayEndpoint(UWINPAY_BALANCE_PATH);
  const reqPayload = {
    merchant_code: UWINPAY_MERCHANT_CODE
  };
  reqPayload.sign = signUwinpayParams(reqPayload);

  const resp = await fetch(requestUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });
  const json = await resp.json().catch(() => ({}));
  const codeNum = json?.code !== undefined ? Number(json.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !json?.data) {
    throw new Error(json?.message || json?.msg || "Failed to query UwinPay balance");
  }
  return json.data;
}

async function dispatchWebhook(order) {
  const targetUrl = order.notify_url || DEFAULT_WEBHOOK_URL;
  if (!targetUrl) {
    console.log("No notify_url set for order:", order.order_id);
    return { sent: false, reason: "missing_notify_url" };
  }

  const webhookPayload = {
    order_id: order.order_id,
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    status: order.status,
    utr: order.utr || ""
  };

  if (WEBHOOK_SECRET) {
    webhookPayload.sign = signHmacPayload(webhookPayload, WEBHOOK_SECRET);
  } else {
    console.warn("WARNING: WEBHOOK_SECRET is empty on novapay-upi-gateway");
  }

  console.log("Sending webhook to:", targetUrl, JSON.stringify(webhookPayload));

  try {
    const resp = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(webhookPayload)
    });
    const text = await resp.text();
    console.log("Webhook response:", resp.status, text);
    return { sent: true, status: resp.status, body: text };
  } catch (err) {
    console.error("Webhook request failed:", err.message);
    return { sent: false, error: err.message };
  }
}

async function dispatchPayoutWebhook(payout) {
  const targetUrl = payout.notify_url || DEFAULT_PAYOUT_WEBHOOK_URL;
  if (!targetUrl) {
    return { sent: false, reason: "missing_notify_url" };
  }

  const webhookPayload = {
    event: "payout.status",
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

  if (WEBHOOK_SECRET) {
    webhookPayload.sign = signHmacPayload(webhookPayload, WEBHOOK_SECRET);
  }

  try {
    const resp = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(webhookPayload)
    });
    const text = await resp.text();
    return { sent: true, status: resp.status, body: text };
  } catch (err) {
    console.error("Payout webhook failed:", err.message);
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
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return null;
  }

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
    EXTERNAL_REDIRECT_DIRECT || Boolean(UWINPAY_MERCHANT_CODE || UWINPAY_PRIVATE_KEY);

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
      if (!ALLOW_UWINPAY_FALLBACK) {
        err.debug = uwinpayDebug;
        throw err;
      }
      console.warn("UwinPay unavailable, falling back to admin UPI:", fallbackReason);
    }
  }

  const pickedOption = ext
    ? {
        slot_id: "UWINPAY",
        type: "DYNAMIC_QR",
        upi_id: ext.upi_vpa || "",
        qr_url: ""
      }
    : await resolvePaymentOption(merchant_id, slot_id);

  const vpa =
    typeof upi_vpa === "string" && upi_vpa.trim()
      ? upi_vpa.trim()
      : pickedOption.upi_id || "";

  const checkoutUrl =
    EXTERNAL_REDIRECT_DIRECT && ext?.payment_url ? ext.payment_url : defaultCheckoutUrl;

  const order = {
    order_id: orderId,
    external_order_no: ext?.external_order_no || "",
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
    uwinpay_debug: uwinpayDebug
  };

  orders.set(orderId, order);
  saveOrders();
  return order;
}

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    hasSecret: Boolean(WEBHOOK_SECRET),
    uwinpayEnabled: Boolean(UWINPAY_MERCHANT_CODE && UWINPAY_PRIVATE_KEY),
    externalRedirectDirect: EXTERNAL_REDIRECT_DIRECT,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayPayinPath: UWINPAY_PAYIN_PATH,
    uwinpayPayoutPath: UWINPAY_PAYOUT_PATH,
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
    ordersFile: DATA_FILE,
    payoutsFile: PAYOUTS_FILE,
    gatewayUrl: getRequestBaseUrl(req),
    webhookUrl: DEFAULT_WEBHOOK_URL,
    ordersCount: orders.size,
    payoutsCount: payouts.size
  });
});

app.get("/api/debug/outbound-ip", async (_req, res) => {
  try {
    const r = await fetch("https://api.ipify.org?format=json");
    const data = await r.json();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/debug/uwinpay-config", (req, res) => {
  res.json({
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayPayinPath: UWINPAY_PAYIN_PATH,
    uwinpayQueryPath: UWINPAY_QUERY_PATH,
    uwinpayPayoutEndpoint: resolveUwinpayEndpoint(UWINPAY_PAYOUT_PATH),
    uwinpayPayoutQueryEndpoint: resolveUwinpayEndpoint(UWINPAY_PAYOUT_QUERY_PATH),
    uwinpayBalanceEndpoint: resolveUwinpayEndpoint(UWINPAY_BALANCE_PATH),
    uwinpayMerchantCode: UWINPAY_MERCHANT_CODE,
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
    ordersFile: DATA_FILE,
    payoutsFile: PAYOUTS_FILE,
    externalRedirectDirect: EXTERNAL_REDIRECT_DIRECT,
    allowUwinpayFallback: ALLOW_UWINPAY_FALLBACK,
    hasPrivateKeyEnv: Boolean(UWINPAY_PRIVATE_KEY),
    privateKeyRawLength: UWINPAY_PRIVATE_KEY_RAW.length,
    privateKeyNormalizedLength: UWINPAY_PRIVATE_KEY.length,
    privateKeyStartsWithBegin: UWINPAY_PRIVATE_KEY.startsWith("-----BEGIN "),
    hasPublicKeyEnv: Boolean(UWINPAY_PUBLIC_KEY),
    publicKeyRawLength: UWINPAY_PUBLIC_KEY_RAW.length,
    publicKeyNormalizedLength: UWINPAY_PUBLIC_KEY.length
  });
});

app.get("/api/debug/env-keys", (req, res) => {
  const keys = Object.keys(process.env).sort();
  res.json({
    nodeVersion: process.version,
    totalEnvKeys: keys.length,
    uwinpayRelatedKeys: keys.filter((k) =>
      /uwin|external|webhook|upi|merchant|gateway|payout|transfer|balance|file/i.test(k)
    ),
    allKeys: keys
  });
});

app.get("/api/payout/balance", async (req, res) => {
  try {
    const data = await queryUwinpayBalance();
    return res.json({ code: 200, data });
  } catch (err) {
    return res.status(502).json({
      code: 502,
      message: err.message || "Failed to fetch balance"
    });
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

    if (!check.ok) {
      return res.status(400).json({ code: 400, message: check.error });
    }

    const payoutId = `PO${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
    const merchantOrderNo =
      typeof (body.merchant_order_no || body.merchant_order_id) === "string" &&
      String(body.merchant_order_no || body.merchant_order_id).trim()
        ? String(body.merchant_order_no || body.merchant_order_id).trim()
        : payoutId;

    const forwardedIp = normalizeIpv4(
      body.customer_ip ||
        req.headers["x-forwarded-for"] ||
        req.socket?.remoteAddress ||
        ""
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
      remarks: String(body.description || body.remarks || body.note || `Payout ${payoutId}`).slice(
        0,
        80
      ),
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

    payouts.set(payoutId, payout);
    savePayouts();

    return res.json({ code: 200, data: payout });
  } catch (err) {
    console.error("Create payout error:", err);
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

  if (!payout) {
    return res.status(404).json({ code: 404, message: "Payout not found" });
  }

  if (["PENDING", "PROCESSING"].includes(String(payout.status).toUpperCase())) {
    try {
      const qData = await queryUwinpayPayout(payout);
      if (qData) {
        if (qData.order_no) payout.external_order_no = String(qData.order_no).trim();
        if (qData.fee) payout.fee = String(qData.fee).trim();
        if (qData.is_reverse !== undefined) payout.is_reverse = Number(qData.is_reverse);
        payout.status = mapUwinpayPayoutStatus(qData.status, qData.is_reverse);
        if (qData.identifier || qData.utr) {
          payout.utr = String(qData.identifier || qData.utr).trim();
        }
        payout.updated_at = new Date().toISOString();
        savePayouts();
      }
    } catch (_) {}
  }

  return res.json({ code: 200, data: payout });
});

app.post("/api/payout/webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (!sigCheck.skipped && !sigCheck.verified) {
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

    if (!payout) {
      return res.status(404).send("payout_not_found");
    }

    if (body.order_no) payout.external_order_no = String(body.order_no).trim();
    if (body.fee !== undefined) payout.fee = String(body.fee).trim();
    if (body.is_reverse !== undefined) payout.is_reverse = Number(body.is_reverse);
    if (body.error_message !== undefined) payout.error_message = String(body.error_message);
    if (body.account_code) payout.account_code = String(body.account_code).toUpperCase().trim();

    payout.status = mapUwinpayPayoutStatus(body.status, body.is_reverse);
    const utr = String(body.identifier || body.utr || "").trim();
    if (utr) payout.utr = utr;
    payout.updated_at = new Date().toISOString();
    savePayouts();

    await dispatchPayoutWebhook(payout);
    return res.status(200).send("ok");
  } catch (err) {
    console.error("Payout callback error:", err);
    return res.status(500).send("error");
  }
});

app.post("/api/debug/payout-status/:payoutId", async (req, res) => {
  if (process.env.ENABLE_TEST_SETTLE !== "true") {
    return res.status(403).json({ ok: false, error: "Test settlement disabled" });
  }
  const payout = payouts.get(req.params.payoutId);
  if (!payout) {
    return res.status(404).json({ ok: false, error: "Payout not found" });
  }
  const nextSt = String(req.body?.status || "SUCCESS").toUpperCase();
  payout.status = ["SUCCESS", "FAILED", "PROCESSING", "PENDING", "REVERSED"].includes(nextSt)
    ? nextSt
    : "SUCCESS";
  payout.utr = String(req.body?.utr || `UTR${Date.now()}`).trim();
  payout.updated_at = new Date().toISOString();
  savePayouts();
  const webhookResult = await dispatchPayoutWebhook(payout);
  return res.json({ ok: true, data: payout, webhookResult });
});

app.post("/api/external/payin-webhook", async (req, res) => {
  try {
    const body = req.body || {};
    const sigCheck = verifyUwinpaySignature(body);
    if (!sigCheck.skipped && !sigCheck.verified) {
      return res.status(401).send("invalid_sign");
    }

    const orderId = String(body.merchant_order_no || body.order_id || "").trim();
    const order =
      orders.get(orderId) ||
      Array.from(orders.values()).find(
        (o) => body.order_no && o.external_order_no === String(body.order_no)
      );

    if (!order) {
      return res.status(404).send("order_not_found");
    }

    const stNum = Number(body.status);
    const stStr = String(body.status || "").toUpperCase();
    const utr = String(body.identifier || body.utr || "").trim();

    if (stNum === 1 || stNum === 2 || ["PAID", "SUCCESS", "COMPLETED"].includes(stStr)) {
      order.status = "PAID";
    } else if (["FAILED", "EXPIRED", "CANCELLED"].includes(stStr)) {
      order.status = "FAILED";
    }
    if (utr) order.utr = utr;
    saveOrders();

    await dispatchWebhook(order);
    return res.status(200).send("ok");
  } catch (err) {
    console.error("UwinPay callback error:", err);
    return res.status(500).send("error");
  }
});

app.post("/api/h2h/create-order", async (req, res) => {
  try {
    const forwardedIp = String(
      req.body?.customer_ip ||
        req.headers["x-forwarded-for"] ||
        req.socket?.remoteAddress ||
        ""
    )
      .split(",")[0]
      .trim();

    const order = await createOrderRecord({
      ...(req.body || {}),
      customer_ip: forwardedIp,
      baseUrl: getRequestBaseUrl(req)
    });
    if (!order) {
      return res.status(400).json({ code: 400, message: "Invalid amount" });
    }
    return res.json({ code: 200, data: order });
  } catch (err) {
    console.error("Create order error:", err);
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
      req.query.customer_ip ||
        req.headers["x-forwarded-for"] ||
        req.socket?.remoteAddress ||
        ""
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
    if (!order) {
      return res.status(400).send("Invalid amount");
    }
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
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  if (order.status === "PENDING" && order.payment_slot === "UWINPAY") {
    try {
      const qData = await queryUwinpayOrder(order);
      if (qData && (Number(qData.status) === 1 || Number(qData.status) === 2)) {
        order.status = "PAID";
        if (qData.identifier) order.utr = String(qData.identifier);
        saveOrders();
        await dispatchWebhook(order);
      }
    } catch (_) {}
  }

  return res.json({ code: 200, data: order });
});

app.post("/api/orders/:orderId/utr", (req, res) => {
  const orderId = String(req.params.orderId || "").trim();
  const utr = String(req.body?.utr || "").trim();
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }
  if (!utr) {
    return res.json({ ok: true, skipped: true, message: "UTR is optional" });
  }
  order.submitted_utr = utr;
  if (!order.utr) order.utr = utr;
  saveOrders();
  return res.json({ ok: true, order_id: orderId, utr });
});

app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "").trim();
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).send("Order not found");
  }

  const checkoutInit = {
    order_id: order.order_id,
    amount: order.amount,
    upi_id: order.upi_vpa || "",
    reference_text: order.external_reference || "",
    upi_intent_override: order.external_upi_intent || "",
    payment_url_override: order.external_payment_url || "",
    paytm_url: order.paytm_url || "",
    phonepe_url: order.phonepe_url || "",
    gpay_url: order.gpay_url || "",
    qr_url: order.qr_url || "",
    payment_type: order.payment_type || "DYNAMIC_QR",
    payment_slot: order.payment_slot || "SLOT_1",
    merchant_name: MERCHANT_DISPLAY_NAME,
    support_email: SUPPORT_EMAIL,
    note: order.note || order.order_id,
    status: order.status || "PENDING",
    utr: order.utr || "",
    status_url: `/api/h2h/order/${encodeURIComponent(order.order_id)}`,
    utr_submit_url: `/api/orders/${encodeURIComponent(order.order_id)}/utr`
  };

  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${checkoutInit.merchant_name}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f1f5f9;
      color: #1e293b;
      display: flex;
      flex-direction: column;
      align-items: center;
    }
    .page-shell {
      width: 100%;
      max-width: 460px;
      min-height: 100vh;
      background: #f8fafc;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      box-shadow: 0 10px 30px rgba(15, 23, 42, 0.08);
    }
    .top-bar {
      background: #4f6ef7;
      color: #ffffff;
      text-align: center;
      padding: 15px 16px;
      font-size: 18px;
      font-weight: 600;
      letter-spacing: 0.2px;
    }
    .content {
      padding: 16px 14px 20px;
      flex: 1;
    }
    .amount-card {
      background: #ffffff;
      border-radius: 10px;
      padding: 18px 16px;
      box-shadow: 0 2px 8px rgba(15, 23, 42, 0.05);
      border: 1px solid #e2e8f0;
    }
    .amount-label {
      font-size: 14px;
      color: #64748b;
      margin-bottom: 6px;
    }
    .amount-value {
      font-size: 26px;
      font-weight: 700;
      color: #2563eb;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .status-pill {
      font-size: 12px;
      font-weight: 700;
      padding: 4px 10px;
      border-radius: 999px;
      background: #fef3c7;
      color: #92400e;
      text-transform: uppercase;
    }
    .status-pill.paid {
      background: #dcfce7;
      color: #166534;
    }
    .methods-card {
      margin-top: 16px;
      background: #ffffff;
      border-radius: 12px;
      padding: 16px 14px;
      box-shadow: 0 2px 8px rgba(15, 23, 42, 0.05);
      border: 1px solid #e2e8f0;
    }
    .section-title {
      font-size: 14px;
      color: #64748b;
      margin-bottom: 14px;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }
    .method-btn {
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 10px;
      padding: 13px 12px;
      text-decoration: none;
      color: #0f172a;
      font-weight: 700;
      font-size: 15px;
      cursor: pointer;
      transition: transform 0.12s ease, border-color 0.12s ease, box-shadow 0.12s ease;
    }
    .method-btn:hover {
      border-color: #4f6ef7;
      box-shadow: 0 4px 12px rgba(79, 110, 247, 0.1);
    }
    .method-btn:active {
      transform: scale(0.99);
    }
    .method-left {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }
    .chevron {
      color: #334155;
      font-size: 18px;
      font-weight: 600;
      flex-shrink: 0;
    }
    .paytm-word {
      color: #002970;
      font-weight: 800;
      letter-spacing: -0.4px;
      font-size: 18px;
    }
    .paytm-word span {
      color: #00baf2;
    }
    .phonepe-badge {
      width: 22px;
      height: 22px;
      border-radius: 50%;
      background: #5f259f;
      color: #ffffff;
      font-size: 12px;
      font-weight: 800;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .gpay-pill {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      font-weight: 700;
      font-size: 16px;
      color: #1f2937;
    }
    .gpay-g {
      font-weight: 800;
      background: linear-gradient(135deg, #4285f4, #ea4335, #fbbc05, #34a853);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      font-size: 18px;
    }
    .upi-mark {
      font-weight: 900;
      font-style: italic;
      font-size: 17px;
      color: #334155;
      letter-spacing: -0.5px;
    }
    .other-wrap {
      margin-top: 12px;
      display: flex;
      justify-content: center;
    }
    .other-btn {
      width: 56%;
      min-width: 170px;
    }
    .dashed-rules {
      margin-top: 22px;
      border-top: 2px dashed #fda4af;
      border-bottom: 2px dashed #7dd3fc;
      padding: 14px 6px;
      color: #f43f5e;
      font-size: 13px;
      font-style: italic;
      line-height: 1.55;
    }
    .details-panel {
      display: none;
      margin-top: 14px;
      padding: 12px;
      border-radius: 10px;
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      font-size: 13px;
    }
    .qr-box {
      display: none;
      flex-direction: column;
      align-items: center;
      margin-top: 12px;
      padding: 12px;
      border-radius: 10px;
      background: #ffffff;
      border: 1px solid #e2e8f0;
    }
    .qr-box img {
      max-width: 180px;
      max-height: 180px;
      border-radius: 8px;
    }
    .meta-line {
      margin-top: 8px;
      font-size: 12px;
      color: #475569;
      word-break: break-all;
    }
    .paid-banner {
      display: none;
      margin-top: 14px;
      padding: 12px;
      border-radius: 10px;
      background: #dcfce7;
      border: 1px solid #86efac;
      color: #166534;
      font-weight: 700;
      text-align: center;
      font-size: 14px;
    }
    .footer-help {
      background: #ffffff;
      border-top: 1px solid #e2e8f0;
      text-align: center;
      padding: 14px 12px;
      font-size: 13px;
      color: #334155;
    }
  </style>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js" defer></script>
</head>
<body>
  <div class="page-shell">
    <div>
      <div class="top-bar">${checkoutInit.merchant_name}</div>

      <div class="content">
        <div class="amount-card">
          <div class="amount-label">Amount Payable</div>
          <div class="amount-value">
            <span>₹ ${checkoutInit.amount}</span>
            <span id="statusBadge" class="status-pill">${checkoutInit.status}</span>
          </div>
          <div class="meta-line">Order ID: <strong>${checkoutInit.order_id}</strong></div>
          <div id="utrLine" class="meta-line" style="display:none">UTR: <strong id="utrText"></strong></div>
        </div>

        <div class="methods-card">
          <div class="section-title">Choose a payment method to pay</div>

          <div class="grid-2">
            <a id="paytmBtn" class="method-btn" href="#">
              <span class="method-left">
                <span class="paytm-word">Pay<span>tm</span></span>
              </span>
              <span class="chevron">&gt;</span>
            </a>

            <a id="phonepeBtn" class="method-btn" href="#">
              <span class="method-left">
                <span class="phonepe-badge">पे</span>
                <span>PhonePe</span>
              </span>
              <span class="chevron">&gt;</span>
            </a>

            <a id="gpayBtn" class="method-btn" href="#">
              <span class="method-left">
                <span class="gpay-pill"><span class="gpay-g">G</span><span>Pay</span></span>
              </span>
              <span class="chevron">&gt;</span>
            </a>

            <a id="upiBtn" class="method-btn" href="#">
              <span class="method-left">
                <span class="upi-mark">UPI</span>
              </span>
              <span class="chevron">&gt;</span>
            </a>
          </div>

          <div class="other-wrap">
            <button id="otherBtn" type="button" class="method-btn other-btn">
              <span class="method-left">
                <span>▦</span>
                <span>Other</span>
              </span>
              <span class="chevron">&gt;</span>
            </button>
          </div>

          <div id="detailsPanel" class="details-panel">
            <div id="upiIdRow" class="meta-line" style="margin-top:0;display:none">
              UPI ID: <strong id="upiIdVal"></strong>
            </div>
            <div id="refRow" class="meta-line" style="display:none">
              Reference: <span id="refVal"></span>
            </div>
            <div id="emptyNotice" class="meta-line" style="display:none;color:#b91c1c">
              No UPI ID or payment link was returned for this order. Check admin payment options or gateway logs.
            </div>
            <div id="qrBox" class="qr-box">
              <img id="qrImg" alt="Payment QR" style="display:none" />
              <div id="qrcode"></div>
              <div style="margin-top:8px;font-size:12px;color:#475569">Scan with any UPI app to pay</div>
            </div>
          </div>

          <div id="paidBanner" class="paid-banner">Payment Confirmed</div>

          <div class="dashed-rules">
            <div>1. Please make sure you have installed the app</div>
            <div>2. Don't pay for the same link repeatedly</div>
          </div>
        </div>
      </div>
    </div>

    <div class="footer-help">7x24 help:${checkoutInit.support_email}</div>
  </div>

  <script>
    const init = ${JSON.stringify(checkoutInit)};

    function buildFallbackUpiIntent() {
      if (!init.upi_id) return "";
      const params = new URLSearchParams({
        pa: init.upi_id,
        pn: init.merchant_name || "Merchant",
        am: String(init.amount || ""),
        cu: "INR",
        tn: init.note || init.order_id || ""
      });
      return "upi://pay?" + params.toString();
    }

    const upiHref =
      init.upi_intent_override ||
      buildFallbackUpiIntent() ||
      init.payment_url_override ||
      "";

    const paytmBtn = document.getElementById("paytmBtn");
    const phonepeBtn = document.getElementById("phonepeBtn");
    const gpayBtn = document.getElementById("gpayBtn");
    const upiBtn = document.getElementById("upiBtn");
    const otherBtn = document.getElementById("otherBtn");

    const detailsPanel = document.getElementById("detailsPanel");
    const upiIdRow = document.getElementById("upiIdRow");
    const upiIdVal = document.getElementById("upiIdVal");
    const refRow = document.getElementById("refRow");
    const refVal = document.getElementById("refVal");
    const emptyNotice = document.getElementById("emptyNotice");

    if (init.upi_id) {
      upiIdVal.textContent = init.upi_id;
      upiIdRow.style.display = "block";
    }
    if (init.reference_text && init.reference_text !== init.upi_id) {
      refVal.textContent = init.reference_text;
      refRow.style.display = "block";
    }

    function bindAppButton(el, targetUrl) {
      const resolved = String(targetUrl || "").trim();
      if (resolved) {
        el.href = resolved;
        el.addEventListener("click", () => {
          // Allow native link navigation so mobile browsers treat it as a user gesture
        });
      } else {
        el.href = "#detailsPanel";
        el.addEventListener("click", (e) => {
          e.preventDefault();
          emptyNotice.style.display = "block";
          detailsPanel.style.display = "block";
        });
      }
    }

    bindAppButton(paytmBtn, init.paytm_url || upiHref);
    bindAppButton(phonepeBtn, init.phonepe_url || upiHref);
    bindAppButton(gpayBtn, init.gpay_url || upiHref);
    bindAppButton(upiBtn, upiHref || init.payment_url_override);

    otherBtn.addEventListener("click", () => {
      const isOpen = detailsPanel.style.display === "block";
      if (!isOpen && !init.upi_id && !upiHref && !init.qr_url) {
        emptyNotice.style.display = "block";
      }
      detailsPanel.style.display = isOpen ? "none" : "block";
    });

    function applyStatus(st, utr) {
      const upper = String(st || "PENDING").toUpperCase();
      const badge = document.getElementById("statusBadge");
      badge.textContent = upper;
      badge.classList.toggle("paid", upper === "PAID");

      if (utr) {
        document.getElementById("utrLine").style.display = "block";
        document.getElementById("utrText").textContent = utr;
      }
      if (upper === "PAID") {
        document.getElementById("paidBanner").style.display = "block";
      }
    }

    applyStatus(init.status, init.utr);

    window.addEventListener("DOMContentLoaded", () => {
      const qrBox = document.getElementById("qrBox");
      const qrImg = document.getElementById("qrImg");
      const qrPayload = init.upi_intent_override || upiHref || init.payment_url_override || "";

      if (init.qr_url) {
        qrImg.src = init.qr_url;
        qrImg.style.display = "block";
        qrBox.style.display = "flex";
      } else if (qrPayload && typeof QRCode !== "undefined") {
        qrBox.style.display = "flex";
        new QRCode(document.getElementById("qrcode"), {
          text: qrPayload,
          width: 170,
          height: 170
        });
      }
    });

    const poller = setInterval(async () => {
      try {
        const r = await fetch(init.status_url, { cache: "no-store" });
        const j = await r.json();
        if (j?.data?.status) {
          applyStatus(j.data.status, j.data.utr);
          if (String(j.data.status).toUpperCase() === "PAID") {
            clearInterval(poller);
          }
        }
      } catch (_) {}
    }, 3000);
  </script>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log(`Gateway listening on port ${PORT}`);
});