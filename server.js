const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = process.env.PORT || 3000;
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const UPI_VPA = process.env.UPI_VPA || "yourname@upi";
const PAYEE_NAME = process.env.PAYEE_NAME || "NovaPay";
const WEBHOOK_SECRET =
  process.env.WEBHOOK_SECRET ||
  process.env.NOVAPAY_WEBHOOK_SECRET ||
  "change_this_webhook_secret";

const orders = new Map();
const payouts = new Map();

function signPayload(payload, secret) {
  const canonical = Object.keys(payload)
    .filter((k) => k !== "sign" && payload[k] !== undefined && payload[k] !== null)
    .sort()
    .map((k) => `${k}=${typeof payload[k] === "object" ? JSON.stringify(payload[k]) : payload[k]}`)
    .join("&");
  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
}

function buildUpiIntent(amount, orderId, note) {
  const params = new URLSearchParams({
    pa: UPI_VPA,
    pn: PAYEE_NAME,
    am: Number(amount).toFixed(2),
    cu: "INR",
    tr: orderId,
    tn: note || `Order ${orderId}`,
  });
  return `upi://pay?${params.toString()}`;
}

async function sendWebhook(order) {
  if (!order.notify_url) return;

  const payload = {
    event: "payment.paid",
    status: "PAID",
    order_id: order.order_id,
    merchant_order_id: order.merchant_order_id,
    amount: Number(order.amount).toFixed(2),
    utr: order.utr || "",
    timestamp: Date.now(),
  };
  payload.sign = signPayload(payload, WEBHOOK_SECRET);

  try {
    await fetch(order.notify_url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    console.error("Webhook error:", err.message);
  }
}

app.get("/", (req, res) => {
  res.json({
    code: 200,
    service: "NovaPay Gateway",
    status: "running",
  });
});

// Create deposit order & return hosted checkout URL
app.post("/api/h2h/create-order", (req, res) => {
  const amount = Number(req.body.amount);
  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ code: 400, message: "Invalid amount" });
  }

  const orderId = `NP${Date.now()}${Math.floor(100 + Math.random() * 900)}`;
  const merchantOrderId = req.body.merchant_order_id || orderId;
  const note = req.body.note || `Order ${orderId}`;
  const upiIntent = buildUpiIntent(amount, orderId, note);
  const checkoutUrl = `${PUBLIC_BASE_URL}/pay?order_id=${encodeURIComponent(orderId)}`;

  const order = {
    order_id: orderId,
    merchant_order_id: merchantOrderId,
    amount: amount.toFixed(2),
    note,
    upi_vpa: UPI_VPA,
    upi_intent: upiIntent,
    checkout_url: checkoutUrl,
    notify_url: req.body.notify_url || "",
    status: "PENDING",
    utr: "",
  };

  orders.set(orderId, order);

  return res.json({
    code: 200,
    message: "OK",
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      deeplink: checkoutUrl,
      checkout_url: checkoutUrl,
      upi_intent: upiIntent,
    },
  });
});

// Confirm payment & trigger webhook
app.post("/api/h2h/confirm", async (req, res) => {
  const { order_id, utr } = req.body || {};
  const order = orders.get(order_id);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }

  order.status = "PAID";
  order.utr = (utr || `UTR${Date.now()}`).trim();
  await sendWebhook(order);

  return res.json({
    code: 200,
    message: "Payment confirmed",
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      utr: order.utr,
    },
  });
});

// Payout endpoint for test game / merchant withdrawals
app.post("/api/v1/payouts", (req, res) => {
  const { beneficiary_name, account_number, ifsc, amount, mode, reference_id } = req.body || {};
  const amt = Number(amount);

  if (!beneficiary_name || !account_number || !ifsc || !Number.isFinite(amt) || amt <= 0) {
    return res.status(400).json({ code: 400, message: "Missing or invalid payout fields" });
  }

  const payoutId = `PO${Date.now()}${Math.floor(100 + Math.random() * 900)}`;
  const payout = {
    payout_id: payoutId,
    reference_id: reference_id || payoutId,
    beneficiary_name,
    account_number,
    ifsc: String(ifsc).toUpperCase(),
    amount: amt.toFixed(2),
    mode: mode || "IMPS",
    status: "PROCESSING",
  };

  payouts.set(payoutId, payout);

  return res.json({
    code: 200,
    message: "Payout initiated",
    data: payout,
  });
});

// Hosted checkout page
app.get("/pay", (req, res) => {
  const orderId = String(req.query.order_id || "");
  const fallbackAmount = Number(req.query.amount || 0);
  const order = orders.get(orderId) || {
    order_id: orderId || "UNKNOWN",
    merchant_order_id: String(req.query.merchant_order_id || ""),
    amount: fallbackAmount > 0 ? fallbackAmount.toFixed(2) : "0.00",
    upi_vpa: UPI_VPA,
    upi_intent: buildUpiIntent(
      fallbackAmount > 0 ? fallbackAmount : 1,
      orderId || "ORDER",
      "NovaPay Checkout"
    ),
    status: "PENDING",
    utr: "",
  };

  const safeUpi = JSON.stringify(order.upi_intent);
  const safeOrderId = JSON.stringify(order.order_id);

  res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovaPay Checkout</title>
  <script src="https://cdn.jsdelivr.net/npm/qrcode/build/qrcode.min.js"></script>
  <style>
    body { font-family: Arial, sans-serif; background: #f4f6f9; margin: 0; padding: 16px; color: #111827; }
    .box { max-width: 440px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 20px; box-shadow: 0 4px 16px rgba(0,0,0,0.06); text-align: center; }
    .label { font-size: 13px; color: #6b7280; }
    .amount { font-size: 32px; font-weight: 700; color: #111827; margin: 6px 0 12px; }
    .warn { font-size: 12px; color: #b91c1c; font-weight: 600; margin: 10px 0 14px; }
    canvas { margin: 8px auto; display: block; }
    .app-btn { display: flex; justify-content: space-between; align-items: center; width: 100%; padding: 12px 14px; margin-bottom: 10px; border: 1px solid #e5e7eb; border-radius: 8px; background: #f9fafb; color: #111827; text-decoration: none; font-weight: 600; box-sizing: border-box; }
    input, button { width: 100%; padding: 11px; border-radius: 8px; border: 1px solid #d1d5db; font-size: 14px; box-sizing: border-box; margin-bottom: 10px; }
    .pay-btn { background: #059669; color: #fff; border: none; font-weight: 700; cursor: pointer; }
    .sec-btn { background: #2563eb; color: #fff; border: none; font-weight: 600; cursor: pointer; }
    .status { font-size: 13px; padding: 10px; border-radius: 8px; background: #eff6ff; color: #1e3a8a; margin-top: 8px; word-break: break-word; }
  </style>
</head>
<body>
  <div class="box">
    <div class="label">Amount Payable</div>
    <div class="amount">₹${order.amount}</div>
    <div class="label">Order ID: <strong>${order.order_id}</strong> | Status: <strong id="st">${order.status}</strong></div>
    <div class="label" style="margin-top:4px;">Please fill in UTR after successful payment</div>
    <div style="font-weight:700; margin-top:8px;">Use Mobile Scan QR To Pay</div>

    <canvas id="qrCanvas"></canvas>
    <div class="warn">Do not save QR codes for repeated payments, or the funds may not be credited.</div>
    <button type="button" class="sec-btn" id="dlQrBtn">Save QR</button>

    <div style="text-align:left; font-weight:700; margin:12px 0 8px;">Choose a payment method to pay</div>
    <a class="app-btn" id="paytmLink" href="#"><span>Paytm</span><span>↗</span></a>
    <a class="app-btn" id="phonepeLink" href="#"><span>PhonePe</span><span>↗</span></a>
    <a class="app-btn" id="anyUpiLink" href="#"><span>UPI App (GPay / BHIM / Any)</span><span>↗</span></a>

    <input type="text" id="utrInput" placeholder="Enter 12-digit UTR after payment" value="${order.utr || ""}" />
    <button type="button" class="pay-btn" id="confirmPayBtn">Confirm Payment &amp; Notify</button>

    <div id="msg" class="status" style="display:none;"></div>
  </div>

  <script>
    const upiIntent = ${safeUpi};
    const orderId = ${safeOrderId};

    if (window.QRCode && upiIntent) {
      QRCode.toCanvas(document.getElementById("qrCanvas"), upiIntent, { width: 190 }, function () {});
    }

    document.getElementById("anyUpiLink").href = upiIntent;
    document.getElementById("paytmLink").href = upiIntent.replace(/^upi:\/\//i, "paytmmp://");
    document.getElementById("phonepeLink").href = upiIntent.replace(/^upi:\/\//i, "phonepe://");

    document.getElementById("dlQrBtn").addEventListener("click", () => {
      const canvas = document.getElementById("qrCanvas");
      const a = document.createElement("a");
      a.download = orderId + "-qr.png";
      a.href = canvas.toDataURL("image/png");
      a.click();
    });

    document.getElementById("confirmPayBtn").addEventListener("click", async () => {
      const utr = document.getElementById("utrInput").value.trim();
      const r = await fetch("/api/h2h/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ order_id: orderId, utr })
      });
      const data = await r.json();
      const msgEl = document.getElementById("msg");
      msgEl.style.display = "block";
      if (!r.ok || data.code !== 200) {
        msgEl.textContent = "Error: " + (data.message || "Could not confirm");
        return;
      }
      document.getElementById("st").textContent = "PAID";
      msgEl.textContent = "Confirmed with UTR " + data.data.utr + ". Webhook sent if configured.";
    });
  </script>
</body>
</html>`);
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`NovaPay listening on ${PORT}`);
});