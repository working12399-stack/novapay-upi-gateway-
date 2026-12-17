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

// Merchant 800851 keys (can also be overridden via UWINPAY_PRIVATE_KEY / UWINPAY_PUBLIC_KEY env vars)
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

const MERCHANT_DISPLAY_NAME = (process.env.MERCHANT_NAME || "NovoPay UPI").trim();
const DEFAULT_GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novapay-upi-gateway.onrender.com"
)
  .trim()
  .replace(/\/+$/, "");
const DEFAULT_WEBHOOK_URL = (
  process.env.WEBHOOK_URL || "https://novapay-webhook.onrender.com/webhooks/novapay"
).trim();

const UWINPAY_BASE_URL = (
  process.env.UWINPAY_BASE_URL || "https://in-v2.uwinpay.com"
)
  .trim()
  .replace(/\/+$/, "");
const UWINPAY_PAYIN_PATH = (process.env.UWINPAY_PAYIN_PATH || "/pay").trim();
const UWINPAY_QUERY_PATH = (process.env.UWINPAY_QUERY_PATH || "/pay/query").trim();
const UWINPAY_MERCHANT_CODE = (
  process.env.UWINPAY_MERCHANT_CODE || "800851"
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

const ALLOW_UWINPAY_FALLBACK =
  String(process.env.ALLOW_UWINPAY_FALLBACK || "false")
    .trim()
    .toLowerCase() === "true";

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

function getWebhookOrigin() {
  try {
    const u = new URL(DEFAULT_WEBHOOK_URL);
    return `${u.protocol}//${u.host}`;
  } catch {
    return DEFAULT_WEBHOOK_URL.replace(/\/webhooks\/novapay\/?$/, "").replace(/\/+$/, "");
  }
}

const DATA_FILE = path.resolve("./orders.json");
const orders = new Map();

function loadOrders() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && typeof raw === "object") {
      for (const [key, val] of Object.entries(raw)) {
        orders.set(key, val);
      }
    }
    console.log(`Loaded ${orders.size} orders from disk`);
  } catch (err) {
    console.error("Failed to load orders:", err.message);
  }
}

function saveOrders() {
  try {
    const obj = Object.fromEntries(orders.entries());
    fs.writeFileSync(DATA_FILE, JSON.stringify(obj, null, 2));
  } catch (err) {
    console.error("Failed to save orders:", err.message);
  }
}

loadOrders();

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
          slot_id: data.selected.slot_id || "SLOT_1",
          type: data.selected.type || "DYNAMIC_QR",
          upi_id: data.selected.upi_id || "",
          qr_url: data.selected.qr_url || ""
        };
      }
    }
  } catch (err) {
    console.warn("Could not fetch payment option from webhook service:", err.message);
  }

  return {
    slot_id: "DEFAULT",
    type: "DYNAMIC_QR",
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
  const pathPart = UWINPAY_PAYIN_PATH.startsWith("/")
    ? UWINPAY_PAYIN_PATH
    : `/${UWINPAY_PAYIN_PATH}`;
  const requestUrl = `${UWINPAY_BASE_URL}${pathPart}`;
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

  const pathPart = UWINPAY_QUERY_PATH.startsWith("/")
    ? UWINPAY_QUERY_PATH
    : `/${UWINPAY_QUERY_PATH}`;
  const resp = await fetch(`${UWINPAY_BASE_URL}${pathPart}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(reqPayload)
  });
  const data = await resp.json().catch(() => ({}));
  const codeNum = data?.code !== undefined ? Number(data.code) : undefined;
  if (!resp.ok || (codeNum !== 200 && codeNum !== 0) || !data?.data) return null;
  return data.data;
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
      if (!ALLOW_UWINPAY_FALLBACK) {
        err.debug = uwinpayDebug;
        throw err;
      }
      console.warn("UwinPay failed, falling back to local option:", err.message);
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
    merchant_id: String(merchant_id || "MERCH_DEFAULT").trim(),
    merchant_order_id: merchantOrderId,
    amount: amountStr,
    note: orderNote,
    upi_vpa: vpa,
    qr_url: pickedOption.qr_url || "",
    payment_type: pickedOption.type || "DYNAMIC_QR",
    payment_slot: pickedOption.slot_id || "SLOT_1",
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
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
    gatewayUrl: getRequestBaseUrl(req),
    webhookUrl: DEFAULT_WEBHOOK_URL,
    ordersCount: orders.size
  });
});

app.get("/api/debug/uwinpay-config", (req, res) => {
  res.json({
    uwinpayBaseUrl: UWINPAY_BASE_URL,
    uwinpayPayinPath: UWINPAY_PAYIN_PATH,
    uwinpayQueryPath: UWINPAY_QUERY_PATH,
    uwinpayMerchantCode: UWINPAY_MERCHANT_CODE,
    uwinpayAccountType: UWINPAY_ACCOUNT_TYPE,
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
      /uwin|external|webhook|upi|merchant|gateway/i.test(k)
    ),
    allKeys: keys
  });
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
    qr_url: order.qr_url || "",
    payment_type: order.payment_type || "DYNAMIC_QR",
    payment_slot: order.payment_slot || "SLOT_1",
    merchant_name: MERCHANT_DISPLAY_NAME,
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
  <title>Checkout — ${MERCHANT_DISPLAY_NAME}</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #070b14;
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: #111827;
      border: 1px solid rgba(148, 163, 184, 0.16);
      border-radius: 16px;
      padding: 20px;
    }
    .row { display: flex; justify-content: space-between; margin: 8px 0; font-size: 14px; }
    .muted { color: #94a3b8; }
    .box {
      margin-top: 14px;
      padding: 12px;
      border-radius: 10px;
      background: #0b1120;
      border: 1px solid rgba(148, 163, 184, 0.14);
      font-size: 13px;
      word-break: break-all;
    }
    .qr-wrap {
      display: flex;
      flex-direction: column;
      align-items: center;
      margin-top: 14px;
      padding: 12px;
      border-radius: 12px;
      background: #ffffff;
      color: #0f172a;
    }
    .btn {
      display: block;
      width: 100%;
      text-align: center;
      margin-top: 10px;
      padding: 12px 16px;
      border-radius: 10px;
      background: #22c55e;
      color: #052e16;
      font-weight: 700;
      text-decoration: none;
      box-sizing: border-box;
    }
    .btn-app {
      background: #1d4ed8;
      color: #ffffff;
    }
    .btn-secondary {
      background: #1e293b;
      color: #f8fafc;
    }
    .paid-banner {
      display: none;
      margin-top: 14px;
      padding: 12px;
      border-radius: 10px;
      background: rgba(34, 197, 94, 0.15);
      border: 1px solid rgba(34, 197, 94, 0.4);
      color: #86efac;
      font-weight: 700;
      text-align: center;
    }
  </style>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js" defer></script>
</head>
<body>
  <div class="card">
    <h2 style="margin-top:0">${checkoutInit.merchant_name}</h2>
    <div class="row"><span class="muted">Order ID</span><span>${checkoutInit.order_id}</span></div>
    <div class="row"><span class="muted">Amount</span><span>₹${checkoutInit.amount}</span></div>
    <div class="row"><span class="muted">Status</span><span id="st">${checkoutInit.status}</span></div>
    <div id="utrRow" class="row" style="display:none"><span class="muted">UTR</span><span id="utrVal"></span></div>

    <div id="qrBox" class="qr-wrap" style="display:none">
      <div id="qrcode"></div>
      <div style="margin-top:8px;font-size:12px">Scan with any UPI app to pay</div>
    </div>

    <div id="upiBox" class="box" style="display:none">
      <div id="upiLabel" class="muted" style="margin-bottom:4px">UPI ID</div>
      <div id="upiText"></div>
    </div>

    <a id="upiBtn" class="btn" href="#">Pay with UPI App</a>
    <a id="paytmBtn" class="btn btn-app" href="#">Pay with Paytm</a>
    <a id="phonepeBtn" class="btn btn-app" href="#">Pay with PhonePe</a>
    <a id="webPayBtn" class="btn btn-secondary" href="#" target="_blank" rel="noopener noreferrer">Open Checkout Link</a>

    <div id="paidBanner" class="paid-banner">Payment Confirmed</div>
  </div>
  <script>
    const init = ${JSON.stringify(checkoutInit)};
    const qrPayload = init.upi_intent_override || init.payment_url_override || "";
    const upiHref = init.upi_intent_override || init.payment_url_override || "#";

    const upiBox = document.getElementById("upiBox");
    const upiLabel = document.getElementById("upiLabel");
    const upiText = document.getElementById("upiText");

    if (init.upi_id) {
      upiLabel.textContent = "UPI ID";
      upiText.textContent = init.upi_id;
      upiBox.style.display = "block";
    } else if (init.reference_text) {
      upiLabel.textContent = "Payment Reference";
      upiText.textContent = init.reference_text;
      upiBox.style.display = "block";
    }

    const upiBtn = document.getElementById("upiBtn");
    const paytmBtn = document.getElementById("paytmBtn");
    const phonepeBtn = document.getElementById("phonepeBtn");
    const webPayBtn = document.getElementById("webPayBtn");

    upiBtn.href = upiHref;
    if (upiHref === "#") upiBtn.style.display = "none";

    if (init.paytm_url) {
      paytmBtn.href = init.paytm_url;
    } else {
      paytmBtn.style.display = "none";
    }

    if (init.phonepe_url) {
      phonepeBtn.href = init.phonepe_url;
    } else {
      phonepeBtn.style.display = "none";
    }

    if (init.payment_url_override && init.payment_url_override !== upiHref) {
      webPayBtn.href = init.payment_url_override;
    } else {
      webPayBtn.style.display = "none";
    }

    function applyStatus(st, utr) {
      document.getElementById("st").textContent = st;
      if (utr) {
        document.getElementById("utrRow").style.display = "flex";
        document.getElementById("utrVal").textContent = utr;
      }
      if (String(st).toUpperCase() === "PAID") {
        document.getElementById("paidBanner").style.display = "block";
      }
    }

    applyStatus(init.status, init.utr);

    window.addEventListener("DOMContentLoaded", () => {
      if (qrPayload && typeof QRCode !== "undefined") {
        document.getElementById("qrBox").style.display = "flex";
        new QRCode(document.getElementById("qrcode"), {
          text: qrPayload,
          width: 176,
          height: 176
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