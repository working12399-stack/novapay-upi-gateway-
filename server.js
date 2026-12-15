import crypto from "crypto";
import express from "express";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Headers", "Content-Type");
  next();
});

const PORT = process.env.PORT || 3000;
const WEBHOOK_SECRET = (process.env.WEBHOOK_SECRET || "").trim();
const DEFAULT_UPI_VPA = (process.env.UPI_VPA || "yourname@upi").trim();
const DEFAULT_GATEWAY_URL = (
  process.env.GATEWAY_URL || "https://novopay-upi-gateway.onrender.com"
).trim().replace(/\/+$/, "");
const DEFAULT_WEBHOOK_URL = (
  process.env.WEBHOOK_URL || "https://novapay-webhook.onrender.com/webhooks/novapay"
).trim();

const orders = new Map();

function signPayload(payload, secret) {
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
    webhookPayload.sign = signPayload(webhookPayload, WEBHOOK_SECRET);
  } else {
    console.warn("WARNING: WEBHOOK_SECRET is empty on novopay-upi-gateway; sending unsigned webhook");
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

app.post("/api/h2h/create-order", (req, res) => {
  const numericAmount = Number(req.body?.amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ code: 400, message: "Invalid amount" });
  }

  const orderId = `NP${Date.now()}${Math.floor(1000 + Math.random() * 9000)}`;
  const merchantOrderId =
    typeof req.body?.merchant_order_id === "string" && req.body.merchant_order_id.trim()
      ? req.body.merchant_order_id.trim()
      : orderId;
  const note = typeof req.body?.note === "string" ? req.body.note : `Order ${orderId}`;
  const notifyUrl =
    typeof req.body?.notify_url === "string" && req.body.notify_url.trim()
      ? req.body.notify_url.trim()
      : DEFAULT_WEBHOOK_URL;

  const amountStr = numericAmount.toFixed(2);
  const upiIntent = `upi://pay?pa=${encodeURIComponent(DEFAULT_UPI_VPA)}&pn=NovaPay&am=${encodeURIComponent(amountStr)}&cu=INR&tr=${encodeURIComponent(orderId)}&tn=${encodeURIComponent(note)}`;
  const checkoutUrl = `${DEFAULT_GATEWAY_URL}/pay?order_id=${encodeURIComponent(orderId)}`;

  const order = {
    order_id: orderId,
    merchant_order_id: merchantOrderId,
    amount: amountStr,
    note,
    upi_vpa: DEFAULT_UPI_VPA,
    upi_intent: upiIntent,
    checkout_url: checkoutUrl,
    notify_url: notifyUrl,
    status: "PENDING",
    utr: ""
  };

  orders.set(orderId, order);
  console.log("Order created:", { order_id: orderId, notify_url: notifyUrl, checkout_url: checkoutUrl });

  return res.json({
    code: 200,
    data: order
  });
});

app.get("/api/h2h/order/:orderId", (req, res) => {
  const order = orders.get(req.params.orderId);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }
  return res.json({
    code: 200,
    data: order
  });
});

app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "");
  const order = orders.get(orderId);
  if (!order) {
    return res.status(404).send("Order not found");
  }

  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovoPay Checkout</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #f1f5f9; padding: 20px; margin: 0; }
    .box { max-width: 420px; margin: 0 auto; background: #fff; padding: 20px; border-radius: 12px; box-shadow: 0 4px 16px rgba(0,0,0,0.08); }
    input { width: 100%; padding: 10px; margin: 12px 0; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 15px; box-sizing: border-box; }
    button { width: 100%; padding: 12px; background: #16a34a; color: #fff; border: 0; border-radius: 8px; font-size: 15px; font-weight: 600; cursor: pointer; }
    .msg { margin-top: 12px; padding: 10px; border-radius: 8px; background: #f8fafc; font-size: 13px; }
  </style>
</head>
<body>
  <div class="box">
    <h3>Pay ₹${order.amount}</h3>
    <p style="font-size:13px; color:#475569;">Order: <strong>${order.order_id}</strong></p>
    <input id="utrInput" type="text" placeholder="Enter 12-digit UTR" />
    <button id="confirmBtn" type="button">Confirm Payment &amp; Notify</button>
    <div class="msg" id="msg">Waiting for confirmation...</div>
  </div>
  <script>
    document.getElementById("confirmBtn").addEventListener("click", async () => {
      const utr = document.getElementById("utrInput").value.trim() || String(Math.floor(100000000000 + Math.random() * 900000000000));
      const res = await fetch("/api/h2h/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ order_id: "${order.order_id}", utr })
      });
      const data = await res.json();
      document.getElementById("msg").textContent = data.ok
        ? "Confirmed with UTR " + utr + ". Webhook sent (" + (data.webhook?.status || "done") + ")."
        : (data.error || "Failed");
    });
  </script>
</body>
</html>`);
});

app.post("/api/h2h/confirm", async (req, res) => {
  const orderId = String(req.body?.order_id || "");
  const utr = String(req.body?.utr || "").trim();
  const order = orders.get(orderId);

  if (!order) {
    return res.status(404).json({ ok: false, error: "Order not found" });
  }

  order.status = "PAID";
  if (utr) order.utr = utr;

  const webhookResult = await dispatchWebhook(order);
  return res.json({ ok: true, order, webhook: webhookResult });
});

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    hasSecret: Boolean(WEBHOOK_SECRET),
    gatewayUrl: DEFAULT_GATEWAY_URL,
    webhookUrl: DEFAULT_WEBHOOK_URL
  });
});

app.listen(PORT, () => {
  console.log("NovoPay gateway running on port " + PORT);
});