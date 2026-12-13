const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const publicDir = path.join(__dirname, "public");
app.use(express.static(publicDir));

const CONFIG = {
  upiId: process.env.UPI_ID || "yourname@upi",
  payeeName: process.env.PAYEE_NAME || "NovaPay",
  webhookSecret: process.env.WEBHOOK_SECRET || "change_this_webhook_secret",
  ttlSeconds: 420,
};

const orders = new Map();

function signPayload(payload, secret) {
  const canonical = Object.keys(payload)
    .filter((k) => k !== "sign" && payload[k] !== undefined && payload[k] !== null)
    .sort()
    .map((k) => `${k}=${typeof payload[k] === "object" ? JSON.stringify(payload[k]) : payload[k]}`)
    .join("&");

  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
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

async function sendWebhook(order) {
  if (!order.notify_url) return;

  const body = {
    event: "payment.paid",
    order_id: order.order_id,
    merchant_order_id: order.merchant_order_id,
    amount: order.amount,
    utr: order.utr || "",
    status: order.status,
    timestamp: Math.floor(Date.now() / 1000),
  };
  body.sign = signPayload(body, CONFIG.webhookSecret);

  try {
    await fetch(order.notify_url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch (_) {
    // Ignore network errors in starter
  }
}

app.get("/health", (req, res) => {
  res.status(200).json({ ok: true, service: "novapay-upi-gateway" });
});

app.post("/api/h2h/create-order", (req, res) => {
  const { amount, merchant_order_id, note, notify_url, upi_id } = req.body || {};
  const numericAmount = Number(amount);

  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({
      code: 400,
      message: "Valid positive amount is required",
    });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const orderId = "NP" + Date.now() + Math.floor(100 + Math.random() * 900);
  const expiresAt = nowSec + CONFIG.ttlSeconds;
  const activeUpiId = (upi_id && String(upi_id).trim()) || CONFIG.upiId;

  const deeplink = buildUpiDeeplink({
    upiId: activeUpiId,
    payeeName: CONFIG.payeeName,
    amount: numericAmount,
    orderId,
    note: note || merchant_order_id || orderId,
  });

  const order = {
    order_id: orderId,
    merchant_order_id: merchant_order_id || orderId,
    amount: numericAmount.toFixed(2),
    currency: "INR",
    status: "PENDING",
    utr: null,
    deeplink,
    qr_data: deeplink,
    notify_url: notify_url || "",
    created_at: nowSec,
    expires_at: expiresAt,
  };

  orders.set(orderId, order);

  setTimeout(() => {
    const current = orders.get(orderId);
    if (current && current.status === "PENDING") {
      current.status = "EXPIRED";
    }
  }, CONFIG.ttlSeconds * 1000);

  return res.status(201).json({
    code: 200,
    message: "success",
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      currency: order.currency,
      status: order.status,
      deeplink: order.deeplink,
      qr_data: order.qr_data,
      expires_at: order.expires_at,
    },
  });
});

app.get("/api/h2h/status/:orderId", (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (order.status === "PENDING" && nowSec >= order.expires_at) {
    order.status = "EXPIRED";
  }

  return res.json({
    code: 200,
    message: "success",
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      utr: order.utr,
      expires_at: order.expires_at,
    },
  });
});

app.post("/api/h2h/confirm", async (req, res) => {
  const { order_id, utr } = req.body || {};
  const order = orders.get(order_id);

  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  if (order.status === "EXPIRED") {
    return res.status(400).json({ code: 400, message: "Order is already expired" });
  }

  order.status = "PAID";
  if (utr) {
    order.utr = String(utr).trim();
  }

  await sendWebhook(order);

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
