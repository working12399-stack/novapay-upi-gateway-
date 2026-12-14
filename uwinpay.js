const crypto = require("crypto");

function formatPrivateKey(pemOrBase64) {
  if (!pemOrBase64) return "";
  const trimmed = String(pemOrBase64).trim();
  if (trimmed.includes("BEGIN")) {
    return trimmed.replace(/\\n/g, "\n");
  }
  const clean = trimmed.replace(/\s+/g, "");
  const lines = clean.match(/.{1,64}/g) || [];
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----`;
}

function buildSigningString(params = {}) {
  return Object.keys(params)
    .filter((key) => {
      if (key === "sign") return false;
      const val = params[key];
      return val !== undefined && val !== null && String(val) !== "";
    })
    .sort()
    .map((key) => `${key}=${String(params[key])}`)
    .join("&");
}

function signUwinPayPayload(params, privateKeyRaw) {
  const signingString = buildSigningString(params);
  const privateKey = formatPrivateKey(privateKeyRaw);
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(signingString, "utf8");
  signer.end();
  return signer.sign(privateKey, "base64");
}

async function callUwinPay(endpointPath, params, config) {
  const payload = { ...params };
  payload.sign = signUwinPayPayload(payload, config.privateKey);

  const baseUrl = (config.baseUrl || "https://in-v2.uwinpay.com").replace(/\/+$/, "");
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

async function createUwinPayin(orderInput, config) {
  const params = {
    merchant_code: String(config.merchantCode),
    merchant_order_no: String(orderInput.merchant_order_no),
    name: String(orderInput.name || "Customer"),
    mobile: String(orderInput.mobile || "9999999999"),
    email: String(orderInput.email || "customer@example.com"),
    amount: Number(orderInput.amount).toFixed(2),
    notify_url: String(orderInput.notify_url || config.notifyUrl || ""),
  };
  if (orderInput.page_url) {
    params.page_url = String(orderInput.page_url);
  }
  return callUwinPay("/pay", params, config);
}

async function createUwinPayout(payoutInput, config) {
  const params = {
    merchant_code: String(config.merchantCode),
    merchant_order_no: String(payoutInput.merchant_order_no),
    account_type: String(payoutInput.account_type || "default"),
    account_code: String(payoutInput.ifsc).trim().toUpperCase(),
    account_number: String(payoutInput.account_number).trim(),
    name: String(payoutInput.name || "Beneficiary"),
    mobile: String(payoutInput.mobile || "9999999999"),
    email: String(payoutInput.email || "payout@example.com"),
    amount: Number(payoutInput.amount).toFixed(2),
    notify_url: String(payoutInput.notify_url || config.notifyUrl || ""),
    order_time: Number(payoutInput.order_time || Math.floor(Date.now() / 1000)),
  };
  return callUwinPay("/transfer", params, config);
}

async function queryUwinPayin(merchantOrderNo, config) {
  return callUwinPay(
    "/pay/query",
    {
      merchant_code: String(config.merchantCode),
      merchant_order_no: String(merchantOrderNo),
    },
    config
  );
}

async function queryUwinPayout(merchantOrderNo, config) {
  return callUwinPay(
    "/transfer/query",
    {
      merchant_code: String(config.merchantCode),
      merchant_order_no: String(merchantOrderNo),
    },
    config
  );
}

async function queryUwinBalance(config) {
  return callUwinPay(
    "/balance",
    {
      merchant_code: String(config.merchantCode),
    },
    config
  );
}

module.exports = {
  signUwinPayPayload,
  createUwinPayin,
  createUwinPayout,
  queryUwinPayin,
  queryUwinPayout,
  queryUwinBalance,
}; 
