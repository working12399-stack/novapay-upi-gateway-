const express = require("express");
const crypto = require("crypto");

const app = express();

// Allow cross-origin browser requests from NovaArcade and merchant frontends
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = process.env.PORT || 10000;
const UPI_VPA = (process.env.PAYEE_VPA || process.env.UPI_VPA || "yourname@upi").trim();
const PAYEE_NAME = (process.env.PAYEE_NAME || "NovaPay").trim();
const WEBHOOK_SECRET = (
  process.env.WEBHOOK_SECRET ||
  process.env.NOVAPAY_WEBHOOK_SECRET ||
  process.env.MERCHANT_WEBHOOK_SECRET ||
  "change_this_webhook_secret"
).trim();

const orders = new Map();
const payouts = new Map();

function getBaseUrl(req) {
  const envUrl = String(process.env.PUBLIC_BASE_URL || "").trim();
  if (envUrl && !/localhost|127\.0\.0\.1/i.test(envUrl)) {
    return envUrl.replace(/\/+$/, "");
  }
  const forwardedProto = String(req.headers["x-forwarded-proto"] || "")
    .split(",")[0]
    .trim();
  const proto = forwardedProto || req.protocol || "https";
  const host = req.get("host");
  if (host) {
    return `${proto}://${host}`.replace(/\/+$/, "");
  }
  return `http://localhost:${PORT}`;
}

function signPayload(payload, secret) {
  const canonical = Object.keys(payload)
    .filter((k) => k !== "sign" && payload[k] !== undefined && payload[k] !== null)
    .sort()
    .map((k) => `${k}=${typeof payload[k] === "object" ? JSON.stringify(payload[k]) : payload[k]}`)
    .join("&");
  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
}

function buildUpiIntent(amount, orderId, note, vpaOverride) {
  const params = new URLSearchParams({
    pa: String(vpaOverride || UPI_VPA).trim(),
    pn: PAYEE_NAME,
    am: Number(amount).toFixed(2),
    cu: "INR",
    tr: String(orderId),
    tn: String(note || `Order ${orderId}`),
  });
  return `upi://pay?${params.toString()}`;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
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

async function confirmOrderById(orderId, utr) {
  const order = orders.get(orderId);
  if (!order) {
    return { ok: false, statusCode: 404, message: "Order not found" };
  }
  order.status = "PAID";
  order.utr = (utr || `UTR${Date.now()}`).trim();
  await sendWebhook(order);
  return {
    ok: true,
    statusCode: 200,
    data: {
      order_id: order.order_id,
      merchant_order_id: order.merchant_order_id,
      amount: order.amount,
      status: order.status,
      utr: order.utr,
    },
  };
}

function renderCheckoutPage(req, res, flashMessage = "") {
  const baseUrl = getBaseUrl(req);
  const orderId = String(req.query.order_id || "").trim();
  const fallbackAmount = Number(req.query.amount || 0);
  const existing = orderId ? orders.get(orderId) : null;

  const resolvedOrderId = orderId || `NP${Date.now()}`;
  const resolvedAmount = existing
    ? existing.amount
    : fallbackAmount > 0
      ? fallbackAmount.toFixed(2)
      : "100.00";
  const resolvedVpa = existing ? existing.upi_vpa : UPI_VPA;
  const resolvedUpiIntent = existing
    ? existing.upi_intent
    : buildUpiIntent(resolvedAmount, resolvedOrderId, "NovaPay Checkout", resolvedVpa);

  const order = existing || {
    order_id: resolvedOrderId,
    merchant_order_id: String(req.query.merchant_order_id || ""),
    amount: resolvedAmount,
    note: "NovaPay Checkout",
    upi_vpa: resolvedVpa,
    upi_intent: resolvedUpiIntent,
    checkout_url: `${baseUrl}/pay?order_id=${encodeURIComponent(resolvedOrderId)}`,
    notify_url: "",
    status: "PENDING",
    utr: "",
  };

  if (!existing) {
    orders.set(order.order_id, order);
  }

  const safeUpi = JSON.stringify(order.upi_intent);
  const safeOrderId = JSON.stringify(order.order_id);

  res.set("Cache-Control", "no-store");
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
    <div class="amount">₹${escapeHtml(order.amount)}</div>
    <div class="label">Order ID: <strong>${escapeHtml(order.order_id)}</strong> | Status: <strong id="st">${escapeHtml(order.status)}</strong></div>
    <div class="label" style="margin-top:4px;">Please fill in UTR after successful payment</div>
    <div style="font-weight:700; margin-top:8px;">Use Mobile Scan QR To Pay</div>

    <canvas id="qrCanvas"></canvas>
    <div class="warn">Do not save QR codes for repeated payments, or the funds may not be credited.</div>
    <button type="button" class="sec-btn" id="dlQrBtn" onclick="downloadQr()">Save QR</button>

    <div style="text-align:left; font-weight:700; margin:12px 0 8px;">Choose a payment method to pay</div>
    <a class="app-btn" id="paytmLink" href="#"><span>Paytm</span><span>↗</span></a>
    <a class="app-btn" id="phonepeLink" href="#"><span>PhonePe</span><span>↗</span></a>
    <a class="app-btn" id="anyUpiLink" href="#"><span>UPI App (GPay / BHIM / Any)</span><span>↗</span></a>

    <form id="confirmForm" method="POST" action="/api/h2h/confirm-form">
      <input type="hidden" name="order_id" value="${escapeHtml(order.order_id)}" />
      <input type="text" id="utrInput" name="utr" placeholder="Enter 12-digit UTR after payment" value="${escapeHtml(order.utr || "")}" required />
      <button type="submit" class="pay-btn" id="confirmPayBtn">Confirm Payment &amp; Notify</button>
    </form>

    <div id="msg" class="status" style="display:${flashMessage ? "block" : "none"};">${escapeHtml(flashMessage)}</div>
  </div>

  <script>
    const upiIntent = ${safeUpi};
    const orderId = ${safeOrderId};

    function showBox(text) {
      const msgEl = document.getElementById("msg");
      if (msgEl) {
        msgEl.style.display = "block";
        msgEl.textContent = text;
      }
    }

    window.addEventListener("error", function (e) {
      showBox("JS Error: " + (e.message || "Unknown script error"));
    });

    try {
      if (window.QRCode && upiIntent) {
        QRCode.toCanvas(document.getElementById("qrCanvas"), upiIntent, { width: 190 }, function () {});
      }
    } catch (e) {}

    document.getElementById("anyUpiLink").href = upiIntent;
    document.getElementById("paytmLink").href = upiIntent.replace(/^upi:\/\//i, "paytmmp://");
    document.getElementById("phonepeLink").href = upiIntent.replace(/^upi:\/\//i, "phonepe://");

    function downloadQr() {
      const canvas = document.getElementById("qrCanvas");
      const a = document.createElement("a");
      a.download = orderId + "-qr.png";
      a.href = canvas.toDataURL("image/png");
      a.click();
    }

    document.getElementById("confirmForm").addEventListener("submit", async function (e) {
      const utr = (document.getElementById("utrInput").value || "").trim();
      if (!utr) {
        e.preventDefault();
        showBox("Please enter a UTR number first.");
        return;
      }

      if (typeof window.fetch === "function") {
        e.preventDefault();
        const btn = document.getElementById("confirmPayBtn");
        btn.disabled = true;
        showBox("Confirming payment...");
        try {
          const r = await fetch("/api/h2h/confirm", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ order_id: orderId, utr }),
          });
          const data = await r.json();
          if (!r.ok || data.code !== 200) {
            showBox("Error: " + (data.message || "Could not confirm"));
            return;
          }
          document.getElementById("st").textContent = "PAID";
          showBox("Confirmed with UTR " + data.data.utr + ". Webhook sent if configured.");
        } catch (err) {
          document.getElementById("confirmForm").submit();
        } finally {
          btn.disabled = false;
        }
      }
    });
  </script>
</body>
</html>`);
}

app.get("/", (req, res) => {
  if (req.query.order_id || req.query.amount) {
    return renderCheckoutPage(req, res);
  }
  return res.json({
    code: 200,
    service: "NovaPay Gateway",
    status: "running",
  });
});

app.get("/pay", (req, res) => renderCheckoutPage(req, res));

app.get("/api/h2h/order/:order_id", (req, res) => {
  const order = orders.get(req.params.order_id);
  if (!order) {
    return res.status(404).json({ code: 404, message: "Order not found" });
  }
  return res.json({ code: 200, data: order });
});

app.post("/api/h2h/create-order", (req, res) => {
  const amount = Number(req.body.amount);
  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).json({ code: 400, message: "Invalid amount" });
  }

  const baseUrl = getBaseUrl(req);
  const orderId = `NP${Date.now()}${Math.floor(100 + Math.random() * 900)}`;
  const merchantOrderId = req.body.merchant_order_id || orderId;
  const note = req.body.note || `Order ${orderId}`;
  const vpa = (req.body.upi_id || req.body.payee_vpa || UPI_VPA).trim();
  const upiIntent = buildUpiIntent(amount, orderId, note, vpa);
  const checkoutUrl = `${baseUrl}/pay?order_id=${encodeURIComponent(orderId)}`;

  const order = {
    order_id: orderId,
    merchant_order_id: merchantOrderId,
    amount: amount.toFixed(2),
    note,
    upi_vpa: vpa,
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

app.post("/api/h2h/confirm", async (req, res) => {
  const { order_id, utr } = req.body || {};
  const result = await confirmOrderById(order_id, utr);
  if (!result.ok) {
    return res.status(result.statusCode).json({ code: result.statusCode, message: result.message });
  }
  return res.json({
    code: 200,
    message: "Payment confirmed",
    data: result.data,
  });
});

app.post("/api/h2h/confirm-form", async (req, res) => {
  const orderId = String(req.body.order_id || "").trim();
  const utr = String(req.body.utr || "").trim();
  const result = await confirmOrderById(orderId, utr);
  req.query.order_id = orderId;
  if (!result.ok) {
    return renderCheckoutPage(req, res, "Error: " + result.message);
  }
  return renderCheckoutPage(
    req,
    res,
    `Confirmed with UTR ${result.data.utr}. Webhook sent if configured.`
  );
});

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

app.listen(PORT, "0.0.0.0", () => {
  console.log(`NovaPay listening on ${PORT}`);
});