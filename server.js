const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const publicDir = path.join(__dirname, "public");
const dataDir = path.join(__dirname, "data");
const storeFile = path.join(dataDir, "novapay-store.json");

app.use(express.static(publicDir));

const CONFIG = {
  upiId: process.env.UPI_ID || "yourname@upi",
  payeeName: process.env.PAYEE_NAME || "NovaPay",
  webhookSecret: process.env.WEBHOOK_SECRET || "change_this_webhook_secret",
  authSecret: process.env.AUTH_SECRET || "change_this_auth_secret",
  adminEmail: process.env.ADMIN_EMAIL || "admin@novapay.local",
  adminPassword: process.env.ADMIN_PASSWORD || "Admin@12345",
  merchantEmail: process.env.MERCHANT_EMAIL || "merchant@novapay.local",
  merchantPassword: process.env.MERCHANT_PASSWORD || "Merchant@12345",
  defaultApiKey: process.env.MERCHANT_API_KEY || "np_live_merchant_demo_key_01",
  publicBaseUrl: (process.env.PUBLIC_BASE_URL || "").replace(/\/+$/, ""),
  ttlSeconds: 420,
};

const UWINPAY_CONFIG = {
  baseUrl: (process.env.UWINPAY_BASE_URL || "https://in-v2.uwinpay.com").replace(/\/+$/, ""),
  merchantCode: process.env.UWINPAY_MERCHANT_CODE || "",
  privateKey: (process.env.UWINPAY_PRIVATE_KEY || "").replace(/\\n/g, "\n"),
  publicKey: (process.env.UWINPAY_PUBLIC_KEY || "").replace(/\\n/g, "\n"),
  defaultCustomerName: process.env.UWINPAY_DEFAULT_NAME || "Customer",
  defaultCustomerMobile: process.env.UWINPAY_DEFAULT_MOBILE || "9999999999",
  defaultCustomerEmail: process.env.UWINPAY_DEFAULT_EMAIL || "customer@novapay.local",
};

function hashSecret(val) {
  return crypto.createHash("sha256").update(String(val)).digest("hex");
}

function generateApiKey() {
  return "np_live_" + crypto.randomBytes(16).toString("hex");
}

function defaultState() {
  return {
    merchants: [
      {
        id: "MCH_1001",
        name: "Demo Merchant Store",
        email: CONFIG.merchantEmail,
        passwordHash: hashSecret(CONFIG.merchantPassword),
        apiKey: CONFIG.defaultApiKey,
        webhookUrl: "",
        balance: 5000.0,
        payinRatePct: 2.0,
        payoutRatePct: 1.0,
        payoutFlatFee: 5.0,
        status: "ACTIVE",
      },
    ],
    settlementAccounts: {
      collectionBank: {
        bankName: "",
        accountNumber: "",
        ifsc: "",
        holderName: "",
        upiId: CONFIG.upiId,
      },
      payoutBank: {
        bankName: "",
        accountNumber: "",
        ifsc: "",
        holderName: "",
      },
    },
    providers: [
      {
        id: "PRV_UWINPAY",
        name: "UwinPay Gateway",
        type: "UWINPAY_RSA",
        endpointUrl: UWINPAY_CONFIG.baseUrl,
        priority: 1,
        enabled: false,
        autoRoute: true,
      },
      {
        id: "PRV_LOCAL_UPI",
        name: "NovaPay Native UPI",
        type: "UPI_H2H",
        endpointUrl: "",
        priority: 2,
        enabled: true,
        autoRoute: true,
      },
    ],
    orders: [],
    transactions: [],
    withdrawals: [],
    payouts: [],
  };
}

function loadState() {
  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    if (!fs.existsSync(storeFile)) {
      const initial = defaultState();
      fs.writeFileSync(storeFile, JSON.stringify(initial, null, 2));
      return initial;
    }
    const raw = fs.readFileSync(storeFile, "utf8");
    const parsed = JSON.parse(raw);
    const base = defaultState();
    return {
      ...base,
      ...parsed,
      settlementAccounts: {
        ...base.settlementAccounts,
        ...(parsed.settlementAccounts || {}),
      },
    };
  } catch (_) {
    return defaultState();
  }
}

let db = loadState();

function saveState() {
  try {
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    fs.writeFileSync(storeFile, JSON.stringify(db, null, 2));
  } catch (_) {
    // Ignore write failure on restricted environments
  }
}

function signPayload(payload, secret) {
  const canonical = Object.keys(payload)
    .filter((k) => k !== "sign" && payload[k] !== undefined && payload[k] !== null)
    .sort()
    .map((k) => `${k}=${typeof payload[k] === "object" ? JSON.stringify(payload[k]) : payload[k]}`)
    .join("&");

  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
}

function createToken(user) {
  const payload = Buffer.from(
    JSON.stringify({
      sub: user.id,
      role: user.role,
      email: user.email,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", CONFIG.authSecret)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", CONFIG.authSecret)
    .update(payload)
    .digest("base64url");
  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig))) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function requireAuth(expectedRole) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || "";
    const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    const token = bearer || req.headers["x-auth-token"];
    const session = verifyToken(token);

    if (!session) {
      return res.status(401).json({ code: 401, message: "Unauthorized: please log in" });
    }
    if (expectedRole && session.role !== expectedRole) {
      return res.status(403).json({ code: 403, message: "Forbidden: insufficient role" });
    }
    req.session = session;
    next();
  };
}

function findMerchantByApiKey(req) {
  const apiKey = req.headers["x-api-key"] || (req.body && req.body.api_key) || "";
  if (!apiKey) return null;
  return db.merchants.find((m) => m.apiKey === String(apiKey).trim() && m.status === "ACTIVE") || null;
}

function selectProviderForOrder(preferredProviderId) {
  const activeProviders = db.providers
    .filter((p) => p.enabled)
    .sort((a, b) => Number(a.priority || 99) - Number(b.priority || 99));

  if (preferredProviderId) {
    const specific = activeProviders.find((p) => p.id === preferredProviderId);
    if (specific) return specific;
  }

  const autoProvider = activeProviders.find((p) => p.autoRoute !== false);
  return autoProvider || activeProviders[0] || {
    id: "PRV_LOCAL_UPI",
    name: "NovaPay Native UPI",
    type: "UPI_H2H",
    endpointUrl: "",
  };
}

function buildUpiDeeplink({ upiId, payeeName, amount, orderId, note }) {
  const params = new URLSearchParams({
    pa: upiId,
    pn: payeeName,
    am: Number(amount).toFixed(2),
    cu: "INR",
    tr: orderId,
    tn: note || orderId,
  });
  return `upi://pay?${params.toString()}`;
}

function recordTransaction({ merchantId, type, amount, fee, netAmount, status, referenceId, meta }) {
  const tx = {
    id: "TXN" + Date.now() + Math.floor(100 + Math.random() * 900),
    merchant_id: merchantId,
    type, // PAYIN | PAYOUT | WITHDRAWAL
    amount: Number(amount).toFixed(2),
    fee: Number(fee || 0).toFixed(2),
    net_amount: Number(netAmount).toFixed(2),
    status,
    reference_id: referenceId || "",
    meta: meta || {},
    created_at: new Date().toISOString(),
  };
  db.transactions.unshift(tx);
  return tx;
}

async function sendWebhook(url, payload) {
  if (!url) return;
  const body = { ...payload, timestamp: Math.floor(Date.now() / 1000) };
  body.sign = signPayload(body, CONFIG.webhookSecret);

  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch (_) {
    // Ignore outbound webhook errors
  }
}

// UwinPay SHA256withRSA signing helper
function signUwinPayParams(params, privateKeyPem) {
  const signingString = Object.keys(params)
    .filter((k) => k !== "sign" && params[k] !== undefined && params[k] !== null && String(params[k]) !== "")
    .sort()
    .map((k) => `${k}=${params[k]}`)
    .join("&");

  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingString, "utf8");
  signer.end();
  return signer.sign(privateKeyPem, "base64");
}

async function callUwinPay(endpointPath, rawParams, baseUrlOverride) {
  const baseUrl = (baseUrlOverride || UWINPAY_CONFIG.baseUrl).replace(/\/+$/, "");
  if (!UWINPAY_CONFIG.merchantCode || !UWINPAY_CONFIG.privateKey) {
    return {
      skipped: true,
      reason: "UWINPAY_MERCHANT_CODE or UWINPAY_PRIVATE_KEY not set in environment",
    };
  }

  const payload = {
    ...rawParams,
    merchant_code: UWINPAY_CONFIG.merchantCode,
  };
  payload.sign = signUwinPayParams(payload, UWINPAY_CONFIG.privateKey);

  const res = await fetch(`${baseUrl}${endpointPath}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { code: res.status, message: text };
  }
}

async function forwardToExternalProviderIfConfigured(provider, payload) {
  if (!provider || !provider.endpointUrl || provider.type === "UWINPAY_RSA" || provider.type === "UPI_H2H") {
    return null;
  }
  try {
    const res = await fetch(provider.endpointUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const text = await res.text();
    try {
      return JSON.parse(text);
    } catch (_) {
      return { raw: text };
    }
  } catch (err) {
    return { error: err.message };
  }
}

// Health check
app.get("/health", (req, res) => {
  res.status(200).json({
    ok: true,
    service: "novapay-upi-gateway",
    portals: ["/", "/merchant", "/admin"],
  });
});

// Separate portal routes
app.get("/merchant", (req, res) => {
  res.sendFile(path.join(publicDir, "merchant.html"), (err) => {
    if (err && !res.headersSent) res.status(404).send("merchant.html not found");
  });
});

app.get("/admin", (req, res) => {
  res.sendFile(path.join(publicDir, "admin.html"), (err) => {
    if (err && !res.headersSent) res.status(404).send("admin.html not found");
  });
});

// Auth login for Merchant or Admin
app.post("/api/auth/login", (req, res) => {
  const { email, password, role } = req.body || {};
  const cleanEmail = String(email || "").trim().toLowerCase();
  const cleanPass = String(password || "");

  if (role === "admin") {
    if (cleanEmail === CONFIG.adminEmail.toLowerCase() && cleanPass === CONFIG.adminPassword) {
      const token = createToken({ id: "ADMIN_01", role: "admin", email: cleanEmail });
      return res.json({ code: 200, message: "success", data: { token, role: "admin", email: cleanEmail } });
    }
    return res.status(401).json({ code: 401, message: "Invalid admin credentials" });
  }

  const merchant = db.merchants.find(
    (m) => m.email.toLowerCase() === cleanEmail && m.passwordHash === hashSecret(cleanPass)
  );
  if (!merchant) {
    return res.status(401).json({ code: 401, message: "Invalid merchant credentials" });
  }
  if (merchant.status !== "ACTIVE") {
    return res.status(403).json({ code: 403, message: "Merchant account is suspended" });
  }

  const token = createToken({ id: merchant.id, role: "merchant", email: merchant.email });
  return res.json({
    code: 200,
    message: "success",
    data: {
      token,
      role: "merchant",
      merchant_id: merchant.id,
      name: merchant.name,
      email: merchant.email,
    },
  });
});

// H2H Create Order (supports automatic routing to UwinPay or Native UPI)
app.post("/api/h2h/create-order", async (req, res) => {
  const { amount, merchant_order_id, note, notify_url, upi_id, provider_id, name, mobile, email, page_url } = req.body || {};
  const numericAmount = Number(amount);

  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ code: 400, message: "Valid positive amount is required" });
  }

  const merchant = findMerchantByApiKey(req) || db.merchants[0];
  const provider = selectProviderForOrder(provider_id);

  const nowSec = Math.floor(Date.now() / 1000);
  const orderId = "NP" + Date.now() + Math.floor(100 + Math.random() * 900);
  const cleanMerchantOrderNo = String(merchant_order_id || orderId).trim();
  const expiresAt = nowSec + CONFIG.ttlSeconds;

  const activeUpiId =
    (upi_id && String(upi_id).trim()) ||
    (db.settlementAccounts.collectionBank && db.settlementAccounts.collectionBank.upiId) ||
    CONFIG.upiId;

  let deeplink = buildUpiDeeplink({
    upiId: activeUpiId,
    payeeName: CONFIG.payeeName,
    amount: numericAmount,
    orderId,
    note: note || cleanMerchantOrderNo,
  });

  let upstreamResponse = null;
  let upstreamOrderNo = null;

  if (provider && provider.type === "UWINPAY_RSA") {
    const callbackUrl =
      notify_url ||
      merchant.webhookUrl ||
      (CONFIG.publicBaseUrl ? `${CONFIG.publicBaseUrl}/api/webhooks/uwinpay` : "https://example.com/notify");

    upstreamResponse = await callUwinPay(
      "/pay",
      {
        merchant_order_no: cleanMerchantOrderNo,
        name: String(name || UWINPAY_CONFIG.defaultCustomerName),
        mobile: String(mobile || UWINPAY_CONFIG.defaultCustomerMobile),
        email: String(email || UWINPAY_CONFIG.defaultCustomerEmail),
        amount: numericAmount.toFixed(2),
        notify_url: callbackUrl,
        ...(page_url ? { page_url: String(page_url) } : {}),
      },
      provider.endpointUrl
    );

    if (upstreamResponse && upstreamResponse.data) {
      upstreamOrderNo = upstreamResponse.data.order_no || null;
      if (upstreamResponse.data.pay_link) {
        deeplink = upstreamResponse.data.pay_link;
      }
    }
  } else {
    upstreamResponse = await forwardToExternalProviderIfConfigured(provider, {
      event: "order.created",
      order_id: orderId,
      merchant_id: merchant.id,
      merchant_order_id: cleanMerchantOrderNo,
      amount: numericAmount.toFixed(2),
      upi_id: activeUpiId,
      deeplink,
    });
  }

  const feeAmount = Number(((numericAmount * Number(merchant.payinRatePct || 0)) / 100).toFixed(2));
  const netAmount = Number((numericAmount - feeAmount).toFixed(2));

  const order = {
    order_id: orderId,
    merchant_id: merchant.id,
    merchant_order_id: cleanMerchantOrderNo,
    amount: numericAmount.toFixed(2),
    fee: feeAmount.toFixed(2),
    net_amount: netAmount.toFixed(2),
    currency: "INR",
    status: "PENDING",
    utr: null,
    provider_id: provider.id,
    provider_name: provider.name,
    upstream_order_no: upstreamOrderNo,
    upstream_response: upstreamResponse,
    deeplink,
    qr_data: deeplink,
    notify_url: notify_url || merchant.webhookUrl || "",
    created_at: nowSec,
    expires_at: expiresAt,
  };

  db.orders.unshift(order);
  saveState();

  setTimeout(() => {
    const current = db.orders.find((o) => o.order_id === orderId);
    if (current && current.status === "PENDING") {
      current.status = "EXPIRED";
      saveState();
    }
  }, CONFIG.ttlSeconds * 1000);

  return res.status(201).json({
    code: 200,
    message: "success",
    data: {
      order_id: order.order_id,
      merchant_id: order.merchant_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      fee: order.fee,
      net_amount: order.net_amount,
      currency: order.currency,
      status: order.status,
      provider_id: order.provider_id,
      provider_name: order.provider_name,
      upstream_order_no: order.upstream_order_no,
      deeplink: order.deeplink,
      qr_data: order.qr_data,
      expires_at: order.expires_at,
    },
  });
});

// H2H Status
app.get("/api/h2h/status/:orderId", (req, res) => {
  const order = db.orders.find((o) => o.order_id === req.params.orderId);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (order.status === "PENDING" && nowSec >= order.expires_at) {
    order.status = "EXPIRED";
    saveState();
  }

  return res.json({
    code: 200,
    message: "success",
    data: {
      order_id: order.order_id,
      merchant_id: order.merchant_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      utr: order.utr,
      provider_id: order.provider_id,
      expires_at: order.expires_at,
    },
  });
});

// H2H Confirm Payment / UTR & Credit Merchant Balance
app.post("/api/h2h/confirm", async (req, res) => {
  const { order_id, utr } = req.body || {};
  const order = db.orders.find((o) => o.order_id === order_id);

  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }
  if (order.status === "EXPIRED") {
    return res.status(400).json({ code: 400, message: "Order is already expired" });
  }

  const wasPaid = order.status === "PAID";
  order.status = "PAID";
  if (utr) {
    order.utr = String(utr).trim();
  }

  if (!wasPaid) {
    const merchant = db.merchants.find((m) => m.id === order.merchant_id);
    const amountNum = Number(order.amount);
    const feeNum = Number(order.fee || 0);
    const netNum = Number((amountNum - feeNum).toFixed(2));

    if (merchant) {
      merchant.balance = Number((Number(merchant.balance || 0) + netNum).toFixed(2));
    }

    recordTransaction({
      merchantId: order.merchant_id,
      type: "PAYIN",
      amount: amountNum,
      fee: feeNum,
      netAmount: netNum,
      status: "PAID",
      referenceId: order.utr || order.order_id,
      meta: { order_id: order.order_id, merchant_order_id: order.merchant_order_id },
    });
  }

  saveState();

  await sendWebhook(order.notify_url, {
    event: "payment.paid",
    order_id: order.order_id,
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    utr: order.utr || "",
    status: order.status,
  });

  return res.json({
    code: 200,
    message: "Order marked as PAID",
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      utr: order.utr,
    },
  });
});

// UwinPay Automatic Callback Webhook (status: 0 Pending, -1 Failed, 2 Success)
app.post("/api/webhooks/uwinpay", async (req, res) => {
  const { order_no, merchant_order_no, amount, status } = req.body || {};
  const numericStatus = Number(status);

  const order = db.orders.find(
    (o) =>
      o.order_id === merchant_order_no ||
      o.merchant_order_id === merchant_order_no ||
      (order_no && o.upstream_order_no === order_no)
  );

  if (order) {
    if (numericStatus === 2 && order.status !== "PAID") {
      order.status = "PAID";
      const merchant = db.merchants.find((m) => m.id === order.merchant_id);
      const amountNum = Number(amount || order.amount);
      const feeNum = Number(order.fee || 0);
      const netNum = Number((amountNum - feeNum).toFixed(2));

      if (merchant) {
        merchant.balance = Number((Number(merchant.balance || 0) + netNum).toFixed(2));
      }

      recordTransaction({
        merchantId: order.merchant_id,
        type: "PAYIN",
        amount: amountNum,
        fee: feeNum,
        netAmount: netNum,
        status: "PAID",
        referenceId: order_no || order.order_id,
        meta: { order_id: order.order_id, merchant_order_id: order.merchant_order_id, upstream_order_no: order_no },
      });
      saveState();

      await sendWebhook(order.notify_url, {
        event: "payment.paid",
        order_id: order.order_id,
        merchant_order_id: order.merchant_order_id,
        amount: amountNum.toFixed(2),
        status: "PAID",
      });
    } else if (numericStatus === -1 && order.status === "PENDING") {
      order.status = "FAILED";
      saveState();
    }
  }

  const payout = db.payouts.find(
    (p) => p.payout_id === merchant_order_no || p.reference_id === merchant_order_no
  );

  if (payout) {
    if (numericStatus === 2) {
      payout.status = "SUCCESS";
    } else if (numericStatus === -1 && payout.status !== "FAILED") {
      payout.status = "FAILED";
      const merchant = db.merchants.find((m) => m.id === payout.merchant_id);
      if (merchant) {
        merchant.balance = Number((Number(merchant.balance || 0) + Number(payout.total_debited || 0)).toFixed(2));
      }
    }
    saveState();
  }

  return res.status(200).send("ok");
});

// Merchant Endpoints
app.get("/api/merchant/me", requireAuth("merchant"), (req, res) => {
  const merchant = db.merchants.find((m) => m.id === req.session.sub);
  if (!merchant) return res.status(404).json({ code: 404, message: "Merchant not found" });

  return res.json({
    code: 200,
    data: {
      id: merchant.id,
      name: merchant.name,
      email: merchant.email,
      apiKey: merchant.apiKey,
      webhookUrl: merchant.webhookUrl,
      balance: Number(merchant.balance || 0).toFixed(2),
      payinRatePct: merchant.payinRatePct,
      payoutRatePct: merchant.payoutRatePct,
      payoutFlatFee: merchant.payoutFlatFee,
      status: merchant.status,
    },
  });
});

app.put("/api/merchant/webhook", requireAuth("merchant"), (req, res) => {
  const merchant = db.merchants.find((m) => m.id === req.session.sub);
  if (!merchant) return res.status(404).json({ code: 404, message: "Merchant not found" });

  merchant.webhookUrl = String((req.body && req.body.webhook_url) || "").trim();
  saveState();
  return res.json({ code: 200, message: "Webhook updated", data: { webhookUrl: merchant.webhookUrl } });
});

app.get("/api/merchant/transactions", requireAuth("merchant"), (req, res) => {
  const txns = db.transactions.filter((t) => t.merchant_id === req.session.sub);
  const withdrawals = db.withdrawals.filter((w) => w.merchant_id === req.session.sub);
  const payouts = db.payouts.filter((p) => p.merchant_id === req.session.sub);
  return res.json({ code: 200, data: { transactions: txns, withdrawals, payouts } });
});

app.post("/api/merchant/withdrawals", requireAuth("merchant"), (req, res) => {
  const merchant = db.merchants.find((m) => m.id === req.session.sub);
  if (!merchant) return res.status(404).json({ code: 404, message: "Merchant not found" });

  const { amount, account_number, ifsc, bank_name, holder_name } = req.body || {};
  const amt = Number(amount);
  if (!Number.isFinite(amt) || amt <= 0) {
    return res.status(400).json({ code: 400, message: "Valid withdrawal amount is required" });
  }
  if (!account_number || !ifsc) {
    return res.status(400).json({ code: 400, message: "Bank account number and IFSC are required" });
  }
  if (Number(merchant.balance) < amt) {
    return res.status(400).json({ code: 400, message: "Insufficient merchant balance" });
  }

  merchant.balance = Number((Number(merchant.balance) - amt).toFixed(2));

  const wdr = {
    id: "WDR" + Date.now() + Math.floor(10 + Math.random() * 89),
    merchant_id: merchant.id,
    amount: amt.toFixed(2),
    bank_name: String(bank_name || "").trim(),
    account_number: String(account_number).trim(),
    ifsc: String(ifsc).trim().toUpperCase(),
    holder_name: String(holder_name || merchant.name).trim(),
    status: "PROCESSING",
    created_at: new Date().toISOString(),
  };

  db.withdrawals.unshift(wdr);
  recordTransaction({
    merchantId: merchant.id,
    type: "WITHDRAWAL",
    amount: amt,
    fee: 0,
    netAmount: amt,
    status: "PROCESSING",
    referenceId: wdr.id,
    meta: { account_number: wdr.account_number, ifsc: wdr.ifsc },
  });
  saveState();

  return res.status(201).json({ code: 200, message: "Withdrawal submitted", data: wdr });
});

// Payout API with Bank Account & IFSC (routes automatically via active provider / UwinPay /transfer)
app.post("/api/v1/payouts", async (req, res) => {
  const bearer = (req.headers.authorization || "").startsWith("Bearer ")
    ? req.headers.authorization.slice(7).trim()
    : "";
  const session = verifyToken(bearer);
  const merchant =
    (session && session.role === "merchant" && db.merchants.find((m) => m.id === session.sub)) ||
    findMerchantByApiKey(req);

  if (!merchant) {
    return res.status(401).json({ code: 401, message: "Provide valid x-api-key or merchant token" });
  }

  const { amount, account_number, ifsc, beneficiary_name, mobile, email, reference_id, mode, provider_id, notify_url } =
    req.body || {};
  const amt = Number(amount);
  const cleanAcc = String(account_number || "").trim();
  const cleanIfsc = String(ifsc || "").trim().toUpperCase();

  if (!Number.isFinite(amt) || amt <= 0) {
    return res.status(400).json({ code: 400, message: "Valid positive payout amount is required" });
  }
  if (!cleanAcc || !/^[A-Z]{4}0[A-Z0-9]{6}$/.test(cleanIfsc)) {
    return res.status(400).json({
      code: 400,
      message: "Valid bank account_number and 11-character IFSC code are required",
    });
  }

  const pctFee = (amt * Number(merchant.payoutRatePct || 0)) / 100;
  const flatFee = Number(merchant.payoutFlatFee || 0);
  const totalFee = Number((pctFee + flatFee).toFixed(2));
  const totalDebit = Number((amt + totalFee).toFixed(2));

  if (Number(merchant.balance) < totalDebit) {
    return res.status(400).json({
      code: 400,
      message: `Insufficient balance. Required ₹${totalDebit.toFixed(2)} (Amount ₹${amt.toFixed(2)} + Fee ₹${totalFee.toFixed(2)})`,
    });
  }

  merchant.balance = Number((Number(merchant.balance) - totalDebit).toFixed(2));
  const provider = selectProviderForOrder(provider_id);
  const payoutId = "PO" + Date.now() + Math.floor(100 + Math.random() * 900);
  const refId = String(reference_id || payoutId).trim();

  let upstreamResponse = null;
  if (provider && provider.type === "UWINPAY_RSA") {
    const callbackUrl =
      notify_url ||
      merchant.webhookUrl ||
      (CONFIG.publicBaseUrl ? `${CONFIG.publicBaseUrl}/api/webhooks/uwinpay` : "https://example.com/notify");

    upstreamResponse = await callUwinPay(
      "/transfer",
      {
        merchant_order_no: refId,
        account_type: "default",
        account_code: cleanIfsc,
        account_number: cleanAcc,
        name: String(beneficiary_name || UWINPAY_CONFIG.defaultCustomerName),
        mobile: String(mobile || UWINPAY_CONFIG.defaultCustomerMobile),
        email: String(email || UWINPAY_CONFIG.defaultCustomerEmail),
        amount: amt.toFixed(2),
        notify_url: callbackUrl,
        order_time: Math.floor(Date.now() / 1000),
      },
      provider.endpointUrl
    );
  } else {
    upstreamResponse = await forwardToExternalProviderIfConfigured(provider, {
      event: "payout.initiated",
      payout_id: payoutId,
      reference_id: refId,
      amount: amt.toFixed(2),
      account_number: cleanAcc,
      ifsc: cleanIfsc,
    });
  }

  const payout = {
    payout_id: payoutId,
    merchant_id: merchant.id,
    reference_id: refId,
    amount: amt.toFixed(2),
    fee: totalFee.toFixed(2),
    total_debited: totalDebit.toFixed(2),
    beneficiary_name: String(beneficiary_name || "Beneficiary").trim(),
    account_number: cleanAcc,
    ifsc: cleanIfsc,
    mode: String(mode || "IMPS").toUpperCase(),
    provider_id: provider.id,
    provider_name: provider.name,
    upstream_response: upstreamResponse,
    status: "PROCESSED",
    created_at: new Date().toISOString(),
  };

  db.payouts.unshift(payout);
  recordTransaction({
    merchantId: merchant.id,
    type: "PAYOUT",
    amount: amt,
    fee: totalFee,
    netAmount: totalDebit,
    status: "PROCESSED",
    referenceId: payout.reference_id,
    meta: { payout_id: payoutId, account_number: cleanAcc, ifsc: cleanIfsc },
  });
  saveState();

  return res.status(201).json({
    code: 200,
    message: "Payout initiated",
    data: payout,
  });
});

// Admin Endpoints
app.get("/api/admin/overview", requireAuth("admin"), (req, res) => {
  return res.json({
    code: 200,
    data: {
      merchants: db.merchants.map((m) => ({
        id: m.id,
        name: m.name,
        email: m.email,
        balance: Number(m.balance || 0).toFixed(2),
        payinRatePct: m.payinRatePct,
        payoutRatePct: m.payoutRatePct,
        payoutFlatFee: m.payoutFlatFee,
        status: m.status,
      })),
      settlementAccounts: db.settlementAccounts,
      providers: db.providers,
      recentOrdersCount: db.orders.length,
      recentTransactions: db.transactions.slice(0, 50),
      withdrawals: db.withdrawals,
    },
  });
});

app.post("/api/admin/merchants", requireAuth("admin"), (req, res) => {
  const { name, email, password, payinRatePct, payoutRatePct, payoutFlatFee } = req.body || {};
  const cleanName = String(name || "").trim();
  const cleanEmail = String(email || "").trim().toLowerCase();

  if (!cleanName || !cleanEmail || !password) {
    return res.status(400).json({ code: 400, message: "Name, email, and password are required" });
  }
  if (db.merchants.some((m) => m.email.toLowerCase() === cleanEmail)) {
    return res.status(409).json({ code: 409, message: "Merchant email already exists" });
  }

  const newMerchant = {
    id: "MCH_" + Math.floor(1002 + Math.random() * 8997),
    name: cleanName,
    email: cleanEmail,
    passwordHash: hashSecret(String(password)),
    apiKey: generateApiKey(),
    webhookUrl: "",
    balance: 0,
    payinRatePct: Number(payinRatePct ?? 2.0),
    payoutRatePct: Number(payoutRatePct ?? 1.0),
    payoutFlatFee: Number(payoutFlatFee ?? 5.0),
    status: "ACTIVE",
  };

  db.merchants.push(newMerchant);
  saveState();

  return res.status(201).json({
    code: 200,
    message: "Merchant created",
    data: {
      id: newMerchant.id,
      name: newMerchant.name,
      email: newMerchant.email,
      apiKey: newMerchant.apiKey,
    },
  });
});

app.patch("/api/admin/merchants/:id/rates", requireAuth("admin"), (req, res) => {
  const merchant = db.merchants.find((m) => m.id === req.params.id);
  if (!merchant) return res.status(404).json({ code: 404, message: "Merchant not found" });

  const { payinRatePct, payoutRatePct, payoutFlatFee, status, creditBalance } = req.body || {};
  if (payinRatePct !== undefined) merchant.payinRatePct = Number(payinRatePct);
  if (payoutRatePct !== undefined) merchant.payoutRatePct = Number(payoutRatePct);
  if (payoutFlatFee !== undefined) merchant.payoutFlatFee = Number(payoutFlatFee);
  if (status && ["ACTIVE", "SUSPENDED"].includes(String(status).toUpperCase())) {
    merchant.status = String(status).toUpperCase();
  }
  if (creditBalance !== undefined && Number(creditBalance) !== 0) {
    merchant.balance = Number((Number(merchant.balance || 0) + Number(creditBalance)).toFixed(2));
  }

  saveState();
  return res.json({ code: 200, message: "Merchant settings updated", data: merchant });
});

app.patch("/api/admin/withdrawals/:id", requireAuth("admin"), (req, res) => {
  const wdr = db.withdrawals.find((w) => w.id === req.params.id);
  if (!wdr) return res.status(404).json({ code: 404, message: "Withdrawal not found" });

  const nextStatus = String((req.body && req.body.status) || "").toUpperCase();
  if (!["APPROVED", "REJECTED"].includes(nextStatus)) {
    return res.status(400).json({ code: 400, message: "Status must be APPROVED or REJECTED" });
  }

  if (nextStatus === "REJECTED" && wdr.status !== "REJECTED") {
    const merchant = db.merchants.find((m) => m.id === wdr.merchant_id);
    if (merchant) {
      merchant.balance = Number((Number(merchant.balance || 0) + Number(wdr.amount || 0)).toFixed(2));
    }
  }

  wdr.status = nextStatus;
  const tx = db.transactions.find((t) => t.reference_id === wdr.id && t.type === "WITHDRAWAL");
  if (tx) tx.status = nextStatus;

  saveState();
  return res.json({ code: 200, message: `Withdrawal ${nextStatus}`, data: wdr });
});

app.put("/api/admin/settlement-accounts", requireAuth("admin"), (req, res) => {
  const { collectionBank, payoutBank } = req.body || {};
  if (collectionBank) {
    db.settlementAccounts.collectionBank = {
      ...db.settlementAccounts.collectionBank,
      ...collectionBank,
    };
  }
  if (payoutBank) {
    db.settlementAccounts.payoutBank = {
      ...db.settlementAccounts.payoutBank,
      ...payoutBank,
    };
  }
  saveState();
  return res.json({ code: 200, message: "Settlement bank accounts saved", data: db.settlementAccounts });
});

app.post("/api/admin/providers", requireAuth("admin"), (req, res) => {
  const { name, type, endpointUrl, priority, enabled, autoRoute } = req.body || {};
  if (!name) return res.status(400).json({ code: 400, message: "Provider name is required" });

  const provider = {
    id: "PRV_" + Date.now(),
    name: String(name).trim(),
    type: String(type || "UWINPAY_RSA").trim(),
    endpointUrl: String(endpointUrl || "").trim(),
    priority: Number(priority || db.providers.length + 1),
    enabled: enabled !== false,
    autoRoute: autoRoute !== false,
  };

  db.providers.push(provider);
  saveState();
  return res.status(201).json({ code: 200, message: "Provider linked", data: provider });
});

app.patch("/api/admin/providers/:id", requireAuth("admin"), (req, res) => {
  const provider = db.providers.find((p) => p.id === req.params.id);
  if (!provider) return res.status(404).json({ code: 404, message: "Provider not found" });

  Object.assign(provider, req.body || {});
  saveState();
  return res.json({ code: 200, message: "Provider updated", data: provider });
});

// SPA / Checkout fallback
app.use((req, res) => {
  res.sendFile(path.join(publicDir, "index.html"), (err) => {
    if (err && !res.headersSent) {
      res.status(404).json({ error: "Not found" });
    }
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`NovaPay server running on port ${PORT}`);
});