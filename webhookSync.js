function getWebhookOrigin() {
  return String(
    process.env.WEBHOOK_ORIGIN ||
      process.env.NOTIFY_WEBHOOK_URL ||
      "https://novapay-webhook.onrender.com"
  )
    .replace(/\/webhooks\/novapay\/?$/, "")
    .replace(/\/+$/, "");
}

async function syncOrderFromWebhook(order, persistOrder) {
  if (!order || order.status !== "PENDING") return order;

  try {
    const whOrigin = getWebhookOrigin();
    const res = await fetch(
      `${whOrigin}/api/order-status/${encodeURIComponent(order.order_id)}`,
      { cache: "no-store" }
    );
    if (!res.ok) return order;

    const data = await res.json();
    const whOrder = data && data.order;
    const whStatus = String((whOrder && whOrder.status) || "").toUpperCase();

    if (whStatus === "PAID" || whStatus === "SUCCESS") {
      order.status = "PAID";
      if (whOrder.utr) order.utr = String(whOrder.utr);
      if (typeof persistOrder === "function") {
        await persistOrder(order);
      }
    }
  } catch (_) {
    // Keep current order state if webhook service is unreachable
  }

  return order;
}

function registerOrderStatusSync(app, deps = {}) {
  const { orders, persistOrder, queryUwinpayOrder, dispatchWebhook } = deps;

  app.get("/api/h2h/order/:orderId", async (req, res) => {
    const orderId = req.params.orderId;
    const order = orders && typeof orders.get === "function" ? orders.get(orderId) : null;

    if (!order) {
      return res.status(404).json({ code: 404, message: "Order not found" });
    }

    if (order.status === "PENDING") {
      try {
        if (order.payment_slot === "UWINPAY" && typeof queryUwinpayOrder === "function") {
          const qData = await queryUwinpayOrder(order);
          if (qData && (Number(qData.status) === 1 || Number(qData.status) === 2)) {
            order.status = "PAID";
            if (qData.identifier) order.utr = String(qData.identifier);
            if (typeof persistOrder === "function") await persistOrder(order);
            if (typeof dispatchWebhook === "function") await dispatchWebhook(order);
          }
        }
      } catch (_) {}

      await syncOrderFromWebhook(order, persistOrder);
    }

    return res.json({ code: 200, data: order });
  });
}

module.exports = {
  getWebhookOrigin,
  syncOrderFromWebhook,
  registerOrderStatusSync
};
