import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import QRCode from "qrcode";
import "dotenv/config";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

const DEFAULT_PAYEE_VPA = process.env.PAYEE_VPA || "novapay.demo@okaxis";
const DEFAULT_PAYEE_NAME = process.env.PAYEE_NAME || "NovaPay Gateway";
const PROVIDER_WEBHOOK_SECRET =
  process.env.PROVIDER_WEBHOOK_SECRET || "dev_provider_secret_change_me";
const ADMIN_SECRET = process.env.ADMIN_SECRET || "change_me_admin_secret";
const WEBHOOK_TOLERANCE_SECONDS = Number(
  process.env.WEBHOOK_TOLERANCE_SECONDS || 300
);

// ---------------------------------------------------------------------------
// Starter In-Memory Store (Replace with PostgreSQL + Redis in production)
// ---------------------------------------------------------------------------
const merchants = new Map([
  [
    "mer_demo_001",
    {
      id: "mer_demo_001",
      businessName: "Merchant Demo Store",
      websiteUrl: "https://demostore.example.com",
      apiKey: "sk_test_demo_123456",
      mdrPercent: 2.0,
      upiVpa: DEFAULT_PAYEE_VPA,
      payeeName: DEFAULT_PAYEE_NAME,
      providerMode: "direct_upi", // "direct_upi" | "external_gateway"
      providerOrderEndpoint: "",
      providerApiKey: "",
      providerWebhookSecret: PROVIDER_WEBHOOK_SECRET,
      webhookUrl: "",
      webhookSecret:
        process.env.MERCHANT_WEBHOOK_SECRET || "dev_merchant_secret_change_me",
      pendingBalancePaise: 0,
      settledBalancePaise: 0,
      createdAt: new Date().toISOString(),
    },
  ],
]);

const orders = new Map();
const idempotencyMap = new Map();
const processedWebhookEvents = new Set();

// ---------------------------------------------------------------------------
// Auth & Security Helpers
// ---------------------------------------------------------------------------
function authenticateMerchant(req, res, next) {
  const authHeader = req.header("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  const merchant = Array.from(merchants.values()).find(
    (m) => m.apiKey === token
  );

  if (!merchant) {
    return res.status(401).json({
      error: "Invalid or missing merchant API key.",
    });
  }

  req.merchant = merchant;
  next();
}

function authenticateAdmin(req, res, next) {
  const provided = String(req.header("x-admin-secret") || "").trim();
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(String(ADMIN_SECRET), "utf8");

  if (!provided || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({
      error: "Invalid or missing Admin Secret.",
    });
  }

  next();
}

function serializeMerchant(m, includeSecrets = false) {
  const base = {
    id: m.id,
    businessName: m.businessName,
    websiteUrl: m.websiteUrl,
    mdrPercent: m.mdrPercent,
    upiVpa: m.upiVpa || DEFAULT_PAYEE_VPA,
    payeeName: m.payeeName || DEFAULT_PAYEE_NAME,
    providerMode: m.providerMode || "direct_upi",
    providerOrderEndpoint: m.providerOrderEndpoint || "",
    hasProviderApiKey: Boolean(m.providerApiKey),
    webhookUrl: m.webhookUrl || "",
    pendingBalancePaise: m.pendingBalancePaise,
    settledBalancePaise: m.settledBalancePaise,
    createdAt: m.createdAt,
  };

  if (includeSecrets) {
    base.apiKey = m.apiKey;
    base.providerApiKey = m.providerApiKey || "";
    base.providerWebhookSecret = m.providerWebhookSecret || PROVIDER_WEBHOOK_SECRET;
    base.webhookSecret = m.webhookSecret;
  }

  return base;
}

function buildUpiIntentUri({
  vpa,
  payeeName,
  txnRef,
  amountRupees,
  note,
  appScheme,
}) {
  const params = new URLSearchParams({
    pa: vpa,
    pn: payeeName,
    tr: txnRef,
    am: amountRupees.toFixed(2),
    cu: "INR",
    tn: note || `Order ${txnRef}`,
  });
  const queryString = params.toString();

  const standardUri = `upi://pay?${queryString}`;
  if (!appScheme) return standardUri;
  return `${appScheme}://pay?${queryString}`;
}

function buildAppIntents(vpa, payeeName, txnRef, amountRupees, note) {
  const intentUri = buildUpiIntentUri({
    vpa,
    payeeName,
    txnRef,
    amountRupees,
    note,
  });

  return {
    intentUri,
    appIntents: {
      universal: intentUri,
      paytm: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "paytmmp",
      }),
      gpay: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "tez",
      }),
      phonepe: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "phonepe",
      }),
      bhim: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "bhim",
      }),
      amazonpay: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "amazonpay",
      }),
      cred: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "credpay",
      }),
      mobikwik: buildUpiIntentUri({
        vpa,
        payeeName,
        txnRef,
        amountRupees,
        note,
        appScheme: "mobikwik",
      }),
    },
  };
}

function signPayloadHmacSha256(secret, rawBodyBuffer, timestampSec) {
  const payloadToSign = Buffer.concat([
    Buffer.from(`${timestampSec}.`, "utf8"),
    rawBodyBuffer,
  ]);
  return crypto
    .createHmac("sha256", secret)
    .update(payloadToSign)
    .digest("hex");
}

function verifyWebhookSignature({
  secret,
  rawBodyBuffer,
  timestampHeader,
  signatureHeader,
}) {
  if (!rawBodyBuffer || !Buffer.isBuffer(rawBodyBuffer)) {
    return { valid: false, reason: "Missing raw request body" };
  }

  const ts = Number(timestampHeader);
  if (!Number.isFinite(ts) || ts <= 0) {
    return { valid: false, reason: "Missing or invalid timestamp header" };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > WEBHOOK_TOLERANCE_SECONDS) {
    return {
      valid: false,
      reason: "Webhook timestamp outside allowed tolerance",
    };
  }

  if (typeof signatureHeader !== "string" || !signatureHeader.trim()) {
    return { valid: false, reason: "Missing signature header" };
  }

  const rawSig = signatureHeader.trim();
  const hexCandidate = rawSig.startsWith("sha256=")
    ? rawSig.slice(7).trim()
    : rawSig;

  if (!/^[0-9a-fA-F]{64}$/.test(hexCandidate)) {
    return { valid: false, reason: "Invalid signature format" };
  }

  const expectedHex = signPayloadHmacSha256(secret, rawBodyBuffer, ts);
  const receivedBuf = Buffer.from(hexCandidate, "hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");

  if (receivedBuf.length !== expectedBuf.length) {
    return { valid: false, reason: "Signature length mismatch" };
  }

  const valid = crypto.timingSafeEqual(receivedBuf, expectedBuf);
  return valid
    ? { valid: true }
    : { valid: false, reason: "HMAC signature mismatch" };
}

async function dispatchMerchantWebhook(merchant, eventPayload) {
  if (!merchant || !merchant.webhookUrl) return;

  const timestampSec = Math.floor(Date.now() / 1000);
  const rawBody = Buffer.from(JSON.stringify(eventPayload), "utf8");
  const sig = signPayloadHmacSha256(
    merchant.webhookSecret,
    rawBody,
    timestampSec
  );

  try {
    const resp = await fetch(merchant.webhookUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Gateway-Timestamp": String(timestampSec),
        "X-Gateway-Signature": `sha256=${sig}`,
      },
      body: rawBody,
      signal: AbortSignal.timeout(5000),
    });
    console.log(
      `[Merchant Webhook] ${eventPayload.event} -> ${merchant.webhookUrl} (HTTP ${resp.status})`
    );
  } catch (err) {
    console.error(
      `[Merchant Webhook Error] ${merchant.webhookUrl}:`,
      err.message
    );
  }
}

async function createUpstreamProviderOrder(merchant, orderPayload) {
  if (
    merchant.providerMode !== "external_gateway" ||
    !merchant.providerOrderEndpoint
  ) {
    return null;
  }

  const headers = {
    "Content-Type": "application/json",
  };
  if (merchant.providerApiKey) {
    headers.Authorization = `Bearer ${merchant.providerApiKey}`;
  }

  const resp = await fetch(merchant.providerOrderEndpoint, {
    method: "POST",
    headers,
    body: JSON.stringify(orderPayload),
    signal: AbortSignal.timeout(8000),
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(
      data.error || `Upstream provider rejected order (HTTP ${resp.status})`
    );
  }

  return data;
}

// ---------------------------------------------------------------------------
// 1. Provider Webhook Endpoint (raw body required for exact HMAC check)
// ---------------------------------------------------------------------------
app.post(
  "/v1/webhooks/provider",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    const timestampHeader = req.header("X-Provider-Timestamp");
    const signatureHeader = req.header("X-Provider-Signature");

    let event;
    try {
      event = JSON.parse(req.body.toString("utf8"));
    } catch {
      return res.status(400).json({ error: "Invalid JSON payload" });
    }

    const eventId = event?.id;
    const eventType = event?.type;
    const data = event?.data || {};

    if (!eventId || !eventType || (!data.orderId && !data.providerOrderId)) {
      return res
        .status(400)
        .json({ error: "Missing id, type, or data.orderId" });
    }

    if (processedWebhookEvents.has(eventId)) {
      return res.status(200).json({ received: true, duplicate: true });
    }

    let order = data.orderId ? orders.get(data.orderId) : null;
    if (!order && data.providerOrderId) {
      order = Array.from(orders.values()).find(
        (o) => o.providerOrderId === data.providerOrderId
      );
    }

    if (!order) {
      return res.status(404).json({ error: "Order not found" });
    }

    const merchant = merchants.get(order.merchantId);
    const secretToUse =
      (merchant && merchant.providerWebhookSecret) || PROVIDER_WEBHOOK_SECRET;

    const check = verifyWebhookSignature({
      secret: secretToUse,
      rawBodyBuffer: req.body,
      timestampHeader,
      signatureHeader,
    });

    if (!check.valid) {
      return res.status(401).json({ error: check.reason });
    }

    if (eventType === "payment.succeeded") {
      if (order.status !== "PAID") {
        if (
          typeof data.amountPaise === "number" &&
          data.amountPaise !== order.amountPaise
        ) {
          return res
            .status(409)
            .json({ error: "Paid amount does not match order" });
        }

        order.status = "PAID";
        order.utr = data.utr || `UTR${Date.now()}`;
        order.paidAt = new Date().toISOString();

        if (merchant) {
          merchant.pendingBalancePaise += order.netMerchantAmountPaise;
        }

        processedWebhookEvents.add(eventId);

        await dispatchMerchantWebhook(merchant, {
          id: `evt_${crypto.randomUUID()}`,
          event: "order.paid",
          createdAt: new Date().toISOString(),
          data: {
            orderId: order.id,
            merchantOrderId: order.merchantOrderId,
            amountPaise: order.amountPaise,
            platformFeePaise: order.platformFeePaise,
            netMerchantAmountPaise: order.netMerchantAmountPaise,
            utr: order.utr,
            paidAt: order.paidAt,
          },
        });
      }
    } else if (eventType === "payment.failed") {
      if (order.status === "PENDING") {
        order.status = "FAILED";
        order.failureReason = data.reason || "Payment failed or cancelled";
        order.failedAt = new Date().toISOString();
        processedWebhookEvents.add(eventId);

        await dispatchMerchantWebhook(merchant, {
          id: `evt_${crypto.randomUUID()}`,
          event: "order.failed",
          createdAt: new Date().toISOString(),
          data: {
            orderId: order.id,
            merchantOrderId: order.merchantOrderId,
            reason: order.failureReason,
            failedAt: order.failedAt,
          },
        });
      }
    }

    return res.status(200).json({ received: true, orderStatus: order.status });
  }
);

app.set("trust proxy", true);
app.use(express.json({ limit: "512kb" }));
app.use(express.static(path.join(__dirname, "public")));

// ---------------------------------------------------------------------------
// 2. Merchant Account & Settings Endpoints (Isolated to req.merchant)
// ---------------------------------------------------------------------------
app.get("/v1/merchant/summary", authenticateMerchant, (req, res) => {
  const m = req.merchant;
  const merchantOrders = Array.from(orders.values())
    .filter((o) => o.merchantId === m.id)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  return res.json({
    merchant: serializeMerchant(m, false),
    orders: merchantOrders,
  });
});

app.put("/v1/merchant/settings", authenticateMerchant, (req, res) => {
  const {
    businessName,
    websiteUrl,
    webhookUrl,
    upiVpa,
    payeeName,
    providerMode,
    providerOrderEndpoint,
    providerApiKey,
  } = req.body || {};

  if (typeof businessName === "string" && businessName.trim()) {
    req.merchant.businessName = businessName.trim();
  }
  if (typeof websiteUrl === "string") {
    req.merchant.websiteUrl = websiteUrl.trim();
  }
  if (typeof webhookUrl === "string") {
    req.merchant.webhookUrl = webhookUrl.trim();
  }
  if (typeof upiVpa === "string" && upiVpa.trim()) {
    req.merchant.upiVpa = upiVpa.trim();
  }
  if (typeof payeeName === "string" && payeeName.trim()) {
    req.merchant.payeeName = payeeName.trim();
  }
  if (providerMode === "direct_upi" || providerMode === "external_gateway") {
    req.merchant.providerMode = providerMode;
  }
  if (typeof providerOrderEndpoint === "string") {
    req.merchant.providerOrderEndpoint = providerOrderEndpoint.trim();
  }
  if (typeof providerApiKey === "string" && providerApiKey.trim()) {
    req.merchant.providerApiKey = providerApiKey.trim();
  }

  return res.json({
    ok: true,
    merchant: serializeMerchant(req.merchant, false),
  });
});

// ---------------------------------------------------------------------------
// 3. Admin Endpoints (Inspect All Merchants, Create Merchants, Review Orders)
// ---------------------------------------------------------------------------
app.get("/v1/admin/overview", authenticateAdmin, (req, res) => {
  const allMerchants = Array.from(merchants.values()).map((m) => {
    const mOrders = Array.from(orders.values()).filter(
      (o) => o.merchantId === m.id
    );
    const paidCount = mOrders.filter((o) => o.status === "PAID").length;
    const utrSubmittedCount = mOrders.filter(
      (o) => Boolean(o.customerSubmittedUtr)
    ).length;

    return {
      ...serializeMerchant(m, true),
      orderCount: mOrders.length,
      paidCount,
      utrSubmittedCount,
    };
  });

  const allOrders = Array.from(orders.values()).sort((a, b) =>
    b.createdAt.localeCompare(a.createdAt)
  );

  return res.json({
    merchants: allMerchants,
    orders: allOrders,
  });
});

app.post("/v1/admin/merchants", authenticateAdmin, (req, res) => {
  const {
    businessName,
    websiteUrl,
    upiVpa,
    payeeName,
    mdrPercent,
    webhookUrl,
    providerMode,
    providerOrderEndpoint,
    providerApiKey,
    providerWebhookSecret,
  } = req.body || {};

  if (!businessName || typeof businessName !== "string" || !businessName.trim()) {
    return res.status(400).json({ error: "businessName is required" });
  }

  const id = `mer_${crypto.randomBytes(4).toString("hex")}`;
  const apiKey = `sk_live_${crypto.randomBytes(12).toString("hex")}`;
  const parsedMdr = Number(mdrPercent);

  const newMerchant = {
    id,
    businessName: businessName.trim(),
    websiteUrl: typeof websiteUrl === "string" ? websiteUrl.trim() : "",
    apiKey,
    mdrPercent: Number.isFinite(parsedMdr) && parsedMdr >= 0 ? parsedMdr : 2.0,
    upiVpa:
      typeof upiVpa === "string" && upiVpa.trim()
        ? upiVpa.trim()
        : DEFAULT_PAYEE_VPA,
    payeeName:
      typeof payeeName === "string" && payeeName.trim()
        ? payeeName.trim()
        : businessName.trim(),
    providerMode:
      providerMode === "external_gateway" ? "external_gateway" : "direct_upi",
    providerOrderEndpoint:
      typeof providerOrderEndpoint === "string"
        ? providerOrderEndpoint.trim()
        : "",
    providerApiKey:
      typeof providerApiKey === "string" ? providerApiKey.trim() : "",
    providerWebhookSecret:
      typeof providerWebhookSecret === "string" && providerWebhookSecret.trim()
        ? providerWebhookSecret.trim()
        : PROVIDER_WEBHOOK_SECRET,
    webhookUrl: typeof webhookUrl === "string" ? webhookUrl.trim() : "",
    webhookSecret: `whsec_${crypto.randomBytes(12).toString("hex")}`,
    pendingBalancePaise: 0,
    settledBalancePaise: 0,
    createdAt: new Date().toISOString(),
  };

  merchants.set(id, newMerchant);

  return res.status(201).json({
    ok: true,
    merchant: serializeMerchant(newMerchant, true),
  });
});

// ---------------------------------------------------------------------------
// 4. Create UPI Payment Order (Merchant UPI VPA or Upstream Payment Provider)
// ---------------------------------------------------------------------------
app.post("/v1/orders", authenticateMerchant, async (req, res) => {
  try {
    const idempotencyKey = req.header("Idempotency-Key");
    const { amountPaise, merchantOrderId, customerNote, preferredApp } =
      req.body || {};

    if (!Number.isInteger(amountPaise) || amountPaise < 100) {
      return res.status(400).json({
        error:
          "amountPaise must be an integer >= 100 (e.g., 30000 for ₹300.00)",
      });
    }

    if (!merchantOrderId || typeof merchantOrderId !== "string") {
      return res.status(400).json({ error: "merchantOrderId is required" });
    }

    const idemLookup = idempotencyKey
      ? `${req.merchant.id}:${idempotencyKey}`
      : null;

    if (idemLookup && idempotencyMap.has(idemLookup)) {
      const existingId = idempotencyMap.get(idemLookup);
      const existingOrder = orders.get(existingId);
      if (existingOrder) {
        return res
          .status(200)
          .json({ order: existingOrder, idempotentReplay: true });
      }
    }

    const orderId = `ord_${crypto.randomBytes(8).toString("hex")}`;
    const txnRef = `NP${Date.now()}${crypto.randomInt(100, 999)}`;
    const platformFeePaise = Math.round(
      (amountPaise * req.merchant.mdrPercent) / 100
    );
    const netMerchantAmountPaise = amountPaise - platformFeePaise;
    const amountRupees = amountPaise / 100;
    const note =
      customerNote || `${req.merchant.businessName} - ${merchantOrderId}`;

    let effectiveVpa = req.merchant.upiVpa || DEFAULT_PAYEE_VPA;
    let effectivePayeeName =
      req.merchant.payeeName || req.merchant.businessName || DEFAULT_PAYEE_NAME;
    let providerOrderId = null;
    let externalCheckoutUrl = null;
    let upstreamIntentUri = null;

    if (req.merchant.providerMode === "external_gateway") {
      const upstream = await createUpstreamProviderOrder(req.merchant, {
        orderId,
        txnRef,
        merchantOrderId: merchantOrderId.trim(),
        amountPaise,
        currency: "INR",
        customerNote: note,
        payeeVpa: effectiveVpa,
      });

      if (upstream) {
        providerOrderId = upstream.providerOrderId || upstream.id || null;
        externalCheckoutUrl = upstream.checkoutUrl || null;
        upstreamIntentUri = upstream.intentUri || upstream.upiIntent || null;
        if (upstream.payeeVpa) effectiveVpa = upstream.payeeVpa;
        if (upstream.payeeName) effectivePayeeName = upstream.payeeName;
      }
    }

    const { intentUri, appIntents } = buildAppIntents(
      effectiveVpa,
      effectivePayeeName,
      txnRef,
      amountRupees,
      note
    );

    const finalIntentUri = upstreamIntentUri || intentUri;
    if (upstreamIntentUri) {
      appIntents.universal = upstreamIntentUri;
    }

    const qrImageDataUrl = await QRCode.toDataURL(finalIntentUri, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 260,
    });

    const hostUrl = `${req.protocol}://${req.get("host")}`;
    const checkoutUrl =
      externalCheckoutUrl ||
      `${hostUrl}/?orderId=${encodeURIComponent(orderId)}#checkout`;

    const orderRecord = {
      id: orderId,
      txnRef,
      providerOrderId,
      providerMode: req.merchant.providerMode || "direct_upi",
      merchantId: req.merchant.id,
      businessName: req.merchant.businessName,
      websiteUrl: req.merchant.websiteUrl,
      merchantOrderId: merchantOrderId.trim(),
      customerNote: note,
      preferredApp: preferredApp || "universal",
      currency: "INR",
      amountPaise,
      platformFeePaise,
      netMerchantAmountPaise,
      status: "PENDING",
      paymentMethod: "UPI_INTENT",
      checkoutUrl,
      upi: {
        payeeVpa: effectiveVpa,
        payeeName: effectivePayeeName,
        intentUri: finalIntentUri,
        appIntents,
        qrImageDataUrl,
        expiresAt: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      },
      utr: null,
      customerSubmittedUtr: null,
      utrSubmittedAt: null,
      createdAt: new Date().toISOString(),
    };

    orders.set(orderId, orderRecord);
    if (idemLookup) {
      idempotencyMap.set(idemLookup, orderId);
    }

    return res.status(201).json({ order: orderRecord });
  } catch (err) {
    console.error("[Create Order Error]:", err);
    return res
      .status(500)
      .json({ error: err.message || "Could not create order" });
  }
});

// ---------------------------------------------------------------------------
// 5. Hosted Checkout Public Details + UTR Submission + Status Endpoint
// ---------------------------------------------------------------------------
app.get("/v1/orders/:orderId/checkout", (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ error: "Order not found" });
  }

  return res.json({
    order: {
      id: order.id,
      businessName: order.businessName,
      websiteUrl: order.websiteUrl,
      merchantOrderId: order.merchantOrderId,
      amountPaise: order.amountPaise,
      currency: order.currency,
      status: order.status,
      utr: order.utr,
      customerSubmittedUtr: order.customerSubmittedUtr,
      upi: order.upi,
    },
  });
});

app.post("/v1/orders/:orderId/submit-utr", (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ error: "Order not found" });
  }

  const utrValue = String(req.body?.utr || "").trim();
  if (!/^[A-Za-z0-9_-]{6,32}$/.test(utrValue)) {
    return res.status(400).json({
      error:
        "Enter a valid UTR / Transaction Reference number (6–32 characters).",
    });
  }

  order.customerSubmittedUtr = utrValue;
  order.utrSubmittedAt = new Date().toISOString();
  if (!order.utr) {
    order.utr = utrValue;
  }

  return res.json({
    ok: true,
    orderId: order.id,
    status: order.status,
    utr: order.customerSubmittedUtr,
    submittedAt: order.utrSubmittedAt,
  });
});

app.get("/v1/orders/:orderId/status", authenticateMerchant, (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order || order.merchantId !== req.merchant.id) {
    return res.status(404).json({ error: "Order not found" });
  }

  return res.json({
    orderId: order.id,
    merchantOrderId: order.merchantOrderId,
    status: order.status,
    amountPaise: order.amountPaise,
    netMerchantAmountPaise: order.netMerchantAmountPaise,
    utr: order.utr,
    customerSubmittedUtr: order.customerSubmittedUtr,
    paidAt: order.paidAt || null,
  });
});

// ---------------------------------------------------------------------------
// 6. Sandbox Webhook Simulator (Admin or Local Testing)
// ---------------------------------------------------------------------------
app.post("/v1/sandbox/simulate-webhook", async (req, res) => {
  const { orderId, outcome } = req.body || {};
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).json({ error: "Order not found" });
  }

  const merchant = merchants.get(order.merchantId);
  const secretToUse =
    (merchant && merchant.providerWebhookSecret) || PROVIDER_WEBHOOK_SECRET;

  const isSuccess = outcome !== "FAILED";
  const payloadObj = isSuccess
    ? {
        id: `evt_sim_${Date.now()}`,
        type: "payment.succeeded",
        data: {
          orderId: order.id,
          amountPaise: order.amountPaise,
          utr: order.customerSubmittedUtr || `SIM${Date.now()}`,
        },
      }
    : {
        id: `evt_sim_${Date.now()}`,
        type: "payment.failed",
        data: {
          orderId: order.id,
          reason: "Customer cancelled UPI intent in sandbox",
        },
      };

  const rawBody = Buffer.from(JSON.stringify(payloadObj), "utf8");
  const timestampSec = Math.floor(Date.now() / 1000);
  const signature = signPayloadHmacSha256(secretToUse, rawBody, timestampSec);

  const selfResp = await fetch(`http://127.0.0.1:${PORT}/v1/webhooks/provider`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Provider-Timestamp": String(timestampSec),
      "X-Provider-Signature": `sha256=${signature}`,
    },
    body: rawBody,
  });

  const resultJson = await selfResp.json();
  return res.status(selfResp.status).json({
    sandboxWebhookResult: resultJson,
    order: orders.get(orderId),
  });
});

app.listen(PORT, () => {
  console.log(
    `NovaPay Multi-Merchant Gateway running at http://localhost:${PORT}`
  );
});
