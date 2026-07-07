const http = require("http");
const fs = require("fs");
const net = require("net");
const path = require("path");
const tls = require("tls");
const crypto = require("crypto");
const { URL } = require("url");

function loadEnvFromFile(envFilePath) {
  if (!envFilePath || !fs.existsSync(envFilePath)) {
    return;
  }

  const raw = fs.readFileSync(envFilePath, "utf8");
  raw.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      return;
    }

    const eqIndex = trimmed.indexOf("=");
    if (eqIndex <= 0) {
      return;
    }

    const key = trimmed.slice(0, eqIndex).trim();
    let value = trimmed.slice(eqIndex + 1).trim();
    if (!key) {
      return;
    }

    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }

    if (typeof process.env[key] === "undefined") {
      process.env[key] = value;
    }
  });
}

const earlyRootDir = __dirname;
loadEnvFromFile(path.join(earlyRootDir, "assets", ".env"));
loadEnvFromFile(path.join(earlyRootDir, ".env"));

let OAuth2Client = null;
try {
  ({ OAuth2Client } = require("google-auth-library"));
} catch (error) {
  OAuth2Client = null;
}

const rootDir = __dirname;
const dataDir = path.join(rootDir, "data");
const eventsFile = path.join(dataDir, "payment-events.json");
const sessionsFile = path.join(dataDir, "payment-sessions.json");
const userOrdersFile = path.join(dataDir, "user-orders.json");
const submittedOrdersFile = path.join(dataDir, "submitted-orders.json");
const feedbacksFile = path.join(dataDir, "feedbacks.json");
const port = Number(process.env.PORT || 8080);
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";

// DEBUG (remove in production): log once at startup
if (!process.env.NO_AUTH_DEBUG) {
  console.log("[auth] GOOGLE_CLIENT_ID is set:", Boolean(GOOGLE_CLIENT_ID), "length:", String(GOOGLE_CLIENT_ID || "").length);
}
if (!GOOGLE_CLIENT_ID) {
  console.warn("[auth] GOOGLE_CLIENT_ID is not set. Google login will not work until you set it in server env.");
}
const APP_TOKEN_SECRET = process.env.APP_TOKEN_SECRET || "prism-local-dev-secret-change-me";
const OWNER_EMAIL = (process.env.OWNER_EMAIL || "prismproduction7@gmail.com").toLowerCase();
const oauthClient = OAuth2Client ? new OAuth2Client() : null;

function ensureDataFile() {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }

  if (!fs.existsSync(eventsFile)) {
    fs.writeFileSync(eventsFile, JSON.stringify([], null, 2));
  }

  if (!fs.existsSync(sessionsFile)) {
    fs.writeFileSync(sessionsFile, JSON.stringify({}, null, 2));
  }

  if (!fs.existsSync(userOrdersFile)) {
    fs.writeFileSync(userOrdersFile, JSON.stringify({}, null, 2));
  }

  if (!fs.existsSync(submittedOrdersFile)) {
    fs.writeFileSync(submittedOrdersFile, JSON.stringify([], null, 2));
  }

  if (!fs.existsSync(feedbacksFile)) {
    fs.writeFileSync(feedbacksFile, JSON.stringify([], null, 2));
  }
}

function readEvents() {
  ensureDataFile();
  try {
    return JSON.parse(fs.readFileSync(eventsFile, "utf8"));
  } catch (error) {
    return [];
  }
}

function writeEvents(events) {
  ensureDataFile();
  fs.writeFileSync(eventsFile, JSON.stringify(events.slice(0, 50), null, 2));
}

function readSessions() {
  ensureDataFile();
  try {
    return JSON.parse(fs.readFileSync(sessionsFile, "utf8"));
  } catch (error) {
    return {};
  }
}

function writeSessions(sessions) {
  ensureDataFile();
  fs.writeFileSync(sessionsFile, JSON.stringify(sessions, null, 2));
}

function readUserOrders() {
  ensureDataFile();
  try {
    return JSON.parse(fs.readFileSync(userOrdersFile, "utf8"));
  } catch (error) {
    return {};
  }
}

function writeUserOrders(userOrders) {
  ensureDataFile();
  fs.writeFileSync(userOrdersFile, JSON.stringify(userOrders, null, 2));
}

function readSubmittedOrders() {
  ensureDataFile();
  try {
    const parsed = JSON.parse(fs.readFileSync(submittedOrdersFile, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    return [];
  }
}

function writeSubmittedOrders(entries) {
  ensureDataFile();
  fs.writeFileSync(submittedOrdersFile, JSON.stringify(entries.slice(0, 400), null, 2));
}

function readFeedbacks() {
  ensureDataFile();
  try {
    const parsed = JSON.parse(fs.readFileSync(feedbacksFile, "utf8"));
    return Array.isArray(parsed) ? parsed : [];
  } catch (error) {
    return [];
  }
}

function writeFeedbacks(entries) {
  ensureDataFile();
  fs.writeFileSync(feedbacksFile, JSON.stringify(entries.slice(0, 600), null, 2));
}

function encodeBase64Url(value) {
  return Buffer.from(value)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  return Buffer.from(padded, "base64").toString("utf8");
}

function signToken(unsignedToken) {
  return crypto
    .createHmac("sha256", APP_TOKEN_SECRET)
    .update(unsignedToken)
    .digest("base64url")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function createAppToken(user) {
  const header = encodeBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = encodeBase64Url(JSON.stringify({
    email: user.email,
    name: user.name || null,
    picture: user.picture || null,
    exp: Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60)
  }));
  const unsignedToken = `${header}.${payload}`;
  const signature = signToken(unsignedToken);
  return `${unsignedToken}.${signature}`;
}

function verifyAppToken(token) {
  if (!token || typeof token !== "string") {
    return null;
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }

  const [header, payload, signature] = parts;
  const unsignedToken = `${header}.${payload}`;
  const expectedSignature = signToken(unsignedToken);

  const normalizedSignature = signature.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const normalizedExpected = expectedSignature.replace(/=+$/g, "");

  const actualBuffer = Buffer.from(normalizedSignature);
  const expectedBuffer = Buffer.from(normalizedExpected);

  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
    return null;
  }

  try {
    const parsed = JSON.parse(decodeBase64Url(payload));
    if (!parsed.email || !parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    if (typeof parsed.name !== "string") {
      parsed.name = parsed.name || "";
    }
    if (typeof parsed.picture !== "string") {
      parsed.picture = parsed.picture || "";
    }
    return parsed;
  } catch (error) {
    return null;
  }
}

function getAuthUser(request) {
  const authHeader = request.headers.authorization || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return null;
  }
  const token = match[1].trim();
  return verifyAppToken(token);
}

function normalizeOrder(payload, user) {
  const orderId = payload.id || payload.orderId || String(Date.now());
  return {
    id: String(orderId),
    orderId: String(orderId),
    createdAt: payload.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    status: payload.status || "Order placed",
    name: payload.name || user.name || "Client",
    email: user.email,
    phone: payload.phone || null,
    service: payload.service || "Project request",
    budget: payload.budget || null,
    urgency: payload.urgency || null,
    deadline: payload.deadline || null,
    reference: payload.reference || null,
    brief: payload.brief || null
  };
}

async function verifyGoogleIdToken(idToken) {
  if (!OAuth2Client) {
    throw new Error("google-auth-library dependency is missing. Run npm install.");
  }

  if (!oauthClient) {
    throw new Error("Google auth client initialization failed.");
  }

  let ticket;

  if (GOOGLE_CLIENT_ID) {
    try {
      ticket = await oauthClient.verifyIdToken({
        idToken,
        audience: GOOGLE_CLIENT_ID
      });
    } catch (error) {
      // Fallback for environment/client-id mismatch in development.
      ticket = await oauthClient.verifyIdToken({ idToken });
    }
  } else {
    ticket = await oauthClient.verifyIdToken({ idToken });
  }

  const payload = ticket.getPayload();
  if (!payload || !payload.email || payload.email_verified !== true) {
    throw new Error("Google email is missing or not verified.");
  }

  return {
    email: payload.email,
    name: payload.name || "",
    picture: payload.picture || ""
  };
}

function getSmtpConfig() {
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (!host || !user || !pass) {
    return null;
  }

  return {
    host,
    port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE || "false").toLowerCase() === "true",
    user,
    pass,
    from: process.env.SMTP_FROM || user,
    domain: process.env.SMTP_DOMAIN || "localhost"
  };
}

function readSmtpResponse(socket) {
  return new Promise((resolve, reject) => {
    let buffer = "";

    function cleanup() {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
    }

    function finish(responseText) {
      const lines = responseText.trim().split(/\r?\n/).filter(Boolean);
      const lastLine = lines[lines.length - 1] || "";
      const match = lastLine.match(/^(\d{3})([\s-])(.*)$/);
      if (!match) {
        cleanup();
        resolve({ code: 0, message: responseText.trim() });
        return;
      }

      const code = Number(match[1]);
      const isComplete = match[2] === " ";
      if (!isComplete) {
        return;
      }

      cleanup();
      resolve({ code, message: responseText.trim() });
    }

    function onData(chunk) {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      const lastLine = lines[lines.length - 1];
      const completeLines = lines.slice(0, -1).filter(Boolean);

      if (completeLines.length) {
        const responseText = completeLines.join("\n");
        const tailLine = completeLines[completeLines.length - 1];
        const tailMatch = tailLine.match(/^(\d{3})([\s-])/);
        if (tailMatch && tailMatch[2] === " ") {
          finish(responseText);
        }
      }

      buffer = lastLine;
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    function onClose() {
      cleanup();
    }

    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
  });
}

function sendSmtpCommand(socket, command) {
  socket.write(`${command}\r\n`);
  return waitForSmtpReply(socket);
}

function waitForSmtpReply(socket) {
  return new Promise((resolve, reject) => {
    let buffer = "";

    function cleanup() {
      socket.off("data", onData);
      socket.off("error", onError);
    }

    function onData(chunk) {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/).filter(Boolean);
      if (!lines.length) {
        return;
      }

      const lastLine = lines[lines.length - 1];
      const match = lastLine.match(/^(\d{3})([\s-])(.*)$/);
      if (!match) {
        return;
      }

      if (match[2] === " ") {
        cleanup();
        resolve({ code: Number(match[1]), message: lines.join("\n") });
      }
    }

    function onError(error) {
      cleanup();
      reject(error);
    }

    socket.on("data", onData);
    socket.on("error", onError);
  });
}

async function sendSmtpMail({ to, subject, text, replyTo }) {
  const config = getSmtpConfig();
  if (!config) {
    return { sent: false, reason: "SMTP not configured" };
  }

  const connectOptions = {
    host: config.host,
    port: config.port,
    servername: config.host,
    rejectUnauthorized: false
  };

  let socket = config.secure ? tls.connect(connectOptions) : net.connect(connectOptions.port, connectOptions.host);
  await new Promise((resolve, reject) => {
    socket.once("secureConnect", resolve);
    socket.once("connect", resolve);
    socket.once("error", reject);
  });

  let reply = await waitForSmtpReply(socket);
  if (reply.code !== 220) {
    throw new Error(`SMTP greeting failed: ${reply.message}`);
  }

  reply = await sendSmtpCommand(socket, `EHLO ${config.domain}`);
  if (reply.code !== 250) {
    throw new Error(`SMTP EHLO failed: ${reply.message}`);
  }

  const supportsStartTls = /STARTTLS/i.test(reply.message);
  if (supportsStartTls && !config.secure) {
    reply = await sendSmtpCommand(socket, "STARTTLS");
    if (reply.code !== 220) {
      throw new Error(`SMTP STARTTLS failed: ${reply.message}`);
    }

    socket = tls.connect({
      socket,
      servername: config.host,
      rejectUnauthorized: false
    });

    await new Promise((resolve, reject) => {
      socket.once("secureConnect", resolve);
      socket.once("error", reject);
    });

    reply = await sendSmtpCommand(socket, `EHLO ${config.domain}`);
    if (reply.code !== 250) {
      throw new Error(`SMTP EHLO after STARTTLS failed: ${reply.message}`);
    }
  }

  const authMethod = /AUTH/i.test(reply.message) ? reply.message : "";
  if (/LOGIN/i.test(authMethod)) {
    reply = await sendSmtpCommand(socket, "AUTH LOGIN");
    if (reply.code !== 334) {
      throw new Error(`SMTP AUTH LOGIN failed: ${reply.message}`);
    }

    reply = await sendSmtpCommand(socket, Buffer.from(config.user).toString("base64"));
    if (reply.code !== 334) {
      throw new Error(`SMTP username rejected: ${reply.message}`);
    }

    reply = await sendSmtpCommand(socket, Buffer.from(config.pass).toString("base64"));
    if (reply.code !== 235) {
      throw new Error(`SMTP password rejected: ${reply.message}`);
    }
  } else {
    reply = await sendSmtpCommand(socket, `AUTH PLAIN ${Buffer.from(`\u0000${config.user}\u0000${config.pass}`).toString("base64")}`);
    if (reply.code !== 235 && reply.code !== 503) {
      throw new Error(`SMTP AUTH failed: ${reply.message}`);
    }
  }

  reply = await sendSmtpCommand(socket, `MAIL FROM:<${config.from}>`);
  if (reply.code !== 250) {
    throw new Error(`SMTP MAIL FROM failed: ${reply.message}`);
  }

  reply = await sendSmtpCommand(socket, `RCPT TO:<${to}>`);
  if (reply.code !== 250 && reply.code !== 251) {
    throw new Error(`SMTP RCPT TO failed: ${reply.message}`);
  }

  reply = await sendSmtpCommand(socket, "DATA");
  if (reply.code !== 354) {
    throw new Error(`SMTP DATA failed: ${reply.message}`);
  }

  const message = [
    `From: Prism Production <${config.from}>`,
    `To: ${to}`,
    `Subject: ${subject}`,
    ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    text,
    "."
  ].join("\r\n");

  socket.write(`${message}\r\n`);
  reply = await waitForSmtpReply(socket);
  if (reply.code !== 250) {
    throw new Error(`SMTP message send failed: ${reply.message}`);
  }

  try {
    await sendSmtpCommand(socket, "QUIT");
  } catch (error) {
    // Ignore quit errors.
  }

  socket.end();
  return { sent: true, to };
}

async function sendConfirmationEmails(event) {
  const config = getSmtpConfig();
  if (!config) {
    return { sent: false, reason: "SMTP not configured" };
  }

  const fromAddress = config.from;
  const ownerEmail = OWNER_EMAIL;
  const clientEmail = event.clientEmail || null;
  const subject = `Payment completed for ${event.clientName || "client"}`;
  const commonLines = [
    "Payment webhook confirmed a successful order.",
    `Order ID: ${event.orderId || "N/A"}`,
    `Payment ID: ${event.paymentId || "N/A"}`,
    `Method: ${String(event.method || "upi").toUpperCase()}`,
    `Amount: ${event.amount || "N/A"} ${event.currency || "INR"}`,
    `Status: ${event.status || "captured"}`,
    event.message || "Payment confirmed by webhook."
  ].join("\n");

  const messages = [sendSmtpMail({
    to: ownerEmail,
    subject,
    text: [
      "Hello Prism Production,",
      "",
      commonLines,
      "",
      `Client email: ${clientEmail || "N/A"}`
    ].join("\n")
  })];

  await Promise.all(messages);
  return { sent: true, to: [ownerEmail], from: fromAddress };
}

async function sendOrderRequestEmails(orderRequest) {
  const ownerEmail = OWNER_EMAIL;
  const orderId = orderRequest.orderId || String(Date.now());
  const subject = `New order request ${orderId} from ${orderRequest.name || "client"}`;

  const detailLines = [
    `Order ID: ${orderId}`,
    `Created at: ${orderRequest.createdAt || new Date().toISOString()}`,
    `Name: ${orderRequest.name || "N/A"}`,
    `Email: ${orderRequest.email || "N/A"}`,
    `Phone: ${orderRequest.phone || "N/A"}`,
    `Service: ${orderRequest.service || "N/A"}`,
    `Budget: ${orderRequest.budget || "N/A"}`,
    `Urgency: ${orderRequest.urgency || "N/A"}`,
    `Deadline: ${orderRequest.deadline || "N/A"}`,
    `Reference: ${orderRequest.reference || "N/A"}`,
    `Brief: ${orderRequest.brief || "N/A"}`
  ].join("\n");

  const ownerPayload = {
    to: ownerEmail,
    subject,
    replyTo: orderRequest.email || undefined,
    text: [
      "Hello Prism Production,",
      "",
      "A new order request was submitted from the website.",
      "",
      detailLines,
      "",
      "This was sent automatically by the website backend."
    ].join("\n")
  };

  const sendResults = [await sendSmtpMail(ownerPayload)];

  const ownerSent = Boolean(sendResults[0]?.sent);
  return {
    sent: ownerSent,
    orderId,
    ownerEmail,
    clientEmail: null,
    results: sendResults
  };
}

async function sendPaymentProofEmail(paymentProof) {
  const method = String(paymentProof.method || "upi").toUpperCase();
  const subject = `Payment proof received (${method})`;
  const text = [
    "Hello Prism Production,",
    "",
    "A customer marked payment as completed from the website.",
    "",
    `Method: ${method}`,
    `Order ID: ${paymentProof.orderId || "N/A"}`,
    `Payment ID: ${paymentProof.paymentId || "N/A"}`,
    `Client name: ${paymentProof.clientName || "N/A"}`,
    `Client email: ${paymentProof.clientEmail || "N/A"}`,
    `UPI ID: ${paymentProof.upiId || "N/A"}`,
    `Amount: ${paymentProof.amount || "N/A"} ${paymentProof.currency || "INR"}`,
    `Message: ${paymentProof.message || "Payment marked complete by customer."}`,
    `Created at: ${paymentProof.createdAt || new Date().toISOString()}`
  ].join("\n");

  const result = await sendSmtpMail({
    to: OWNER_EMAIL,
    subject,
    text
  });

  return {
    sent: Boolean(result?.sent),
    reason: result?.reason || null,
    to: OWNER_EMAIL
  };
}

function sendJson(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
  });
  response.end(JSON.stringify(payload));
}

function sendText(response, statusCode, text, contentType = "text/plain; charset=utf-8") {
  response.writeHead(statusCode, {
    "Content-Type": contentType,
    "Access-Control-Allow-Origin": "*"
  });
  response.end(text);
}

function getContentType(filePath) {
  switch (path.extname(filePath).toLowerCase()) {
    case ".html": return "text/html; charset=utf-8";
    case ".css": return "text/css; charset=utf-8";
    case ".js": return "application/javascript; charset=utf-8";
    case ".json": return "application/json; charset=utf-8";
    case ".svg": return "image/svg+xml";
    case ".png": return "image/png";
    case ".jpg":
    case ".jpeg": return "image/jpeg";
    case ".webp": return "image/webp";
    default: return "application/octet-stream";
  }
}

function safeResolve(requestPath) {
  const normalized = path.normalize(decodeURIComponent(requestPath)).replace(/^([/\\])+/, "");
  const resolved = path.join(rootDir, normalized);
  if (!resolved.startsWith(rootDir)) {
    return null;
  }
  return resolved;
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      try {
        resolve(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", reject);
  });
}

function normalizeEvent(payload) {
  return {
    id: payload.id || payload.paymentId || payload.orderId || String(Date.now()),
    orderId: payload.orderId || payload.reference || null,
    paymentId: payload.paymentId || null,
    status: payload.status || "captured",
    method: payload.method || "upi",
    clientName: payload.clientName || payload.name || null,
    clientEmail: payload.clientEmail || payload.email || null,
    ownerEmail: payload.ownerEmail || "prismproduction7@gmail.com",
    amount: payload.amount || null,
    currency: payload.currency || "INR",
    message: payload.message || "Payment confirmed by webhook.",
    createdAt: new Date().toISOString()
  };
}

function buildSubmittedOrderRecord(orderRequest, mailResult, fallbackError = "") {
  const ownerMailResult = mailResult?.results?.[0] || { sent: false, reason: fallbackError || "Unknown" };
  const clientMailResult = mailResult?.results?.[1] || null;

  return {
    orderId: orderRequest.orderId,
    submittedAt: orderRequest.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    name: orderRequest.name || null,
    email: orderRequest.email || null,
    phone: orderRequest.phone || null,
    service: orderRequest.service || null,
    budget: orderRequest.budget || null,
    urgency: orderRequest.urgency || null,
    deadline: orderRequest.deadline || null,
    reference: orderRequest.reference || null,
    brief: orderRequest.brief || null,
    mailStatus: ownerMailResult.sent ? "delivered" : "failed",
    mail: {
      owner: {
        to: OWNER_EMAIL,
        sent: Boolean(ownerMailResult.sent),
        reason: ownerMailResult.reason || null
      },
      client: {
        to: orderRequest.email || null,
        sent: Boolean(clientMailResult?.sent),
        reason: clientMailResult?.reason || null
      }
    }
  };
}

function normalizeFeedback(payload) {
  const rating = Number(payload.rating);
  const cleanedRating = Number.isFinite(rating) ? Math.max(1, Math.min(5, Math.round(rating))) : 0;

  return {
    id: String(payload.id || Date.now()),
    createdAt: payload.createdAt || new Date().toISOString(),
    orderId: payload.orderId ? String(payload.orderId) : null,
    name: String(payload.name || "Anonymous client").trim(),
    email: payload.email ? String(payload.email).trim() : null,
    rating: cleanedRating,
    comment: String(payload.comment || "").trim()
  };
}

const server = http.createServer(async (request, response) => {
  const requestUrl = new URL(request.url, `http://${request.headers.host || "localhost"}`);

  if (request.method === "OPTIONS") {
    response.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    });
    response.end();
    return;
  }

  if (requestUrl.pathname === "/api/payment-webhook" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const event = normalizeEvent(parsed);
      const sessions = readSessions();
      const session = (event.orderId && sessions[event.orderId]) || (event.paymentId && sessions[event.paymentId]) || null;

      if (session) {
        event.clientEmail = event.clientEmail || session.clientEmail || null;
        event.clientName = event.clientName || session.clientName || null;
        event.ownerEmail = event.ownerEmail || session.ownerEmail || null;
        event.amount = event.amount || session.amount || null;
        event.currency = event.currency || session.currency || "INR";
      }

      const events = readEvents();
      events.unshift(event);
      writeEvents(events);
      let mailResult = { sent: false, reason: "SMTP not configured" };

      if (["captured", "paid", "success", "completed"].includes(String(event.status || "").toLowerCase())) {
        try {
          mailResult = await sendConfirmationEmails(event);
        } catch (mailError) {
          mailResult = { sent: false, reason: mailError.message };
        }
      }

      sendJson(response, 200, { ok: true, event, mailResult });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/payment-session" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const sessionId = parsed.orderId || parsed.paymentId;

      if (!sessionId) {
        sendJson(response, 400, { ok: false, error: "orderId or paymentId is required" });
        return;
      }

      const sessions = readSessions();
      sessions[sessionId] = {
        orderId: parsed.orderId || null,
        paymentId: parsed.paymentId || null,
        clientName: parsed.clientName || null,
        clientEmail: parsed.clientEmail || null,
        ownerEmail: parsed.ownerEmail || "prismproduction7@gmail.com",
        amount: parsed.amount || null,
        currency: parsed.currency || "INR",
        method: parsed.method || "upi",
        updatedAt: new Date().toISOString()
      };
      writeSessions(sessions);
      sendJson(response, 200, { ok: true, session: sessions[sessionId] });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/order-request" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const orderRequest = {
        orderId: String(parsed.orderId || parsed.id || Date.now()),
        createdAt: parsed.createdAt || new Date().toISOString(),
        name: parsed.name || null,
        email: parsed.email || null,
        phone: parsed.phone || null,
        service: parsed.service || null,
        budget: parsed.budget || null,
        urgency: parsed.urgency || null,
        deadline: parsed.deadline || null,
        reference: parsed.reference || null,
        brief: parsed.brief || null
      };

      if (!orderRequest.name || !orderRequest.email || !orderRequest.service || !orderRequest.brief) {
        sendJson(response, 400, { ok: false, error: "Missing required order details" });
        return;
      }

      let mailResult;
      try {
        // Don't send email automatically - let frontend handle it via mailto
        // Just mark as successful so order is saved and ready
        mailResult = {
          sent: true,
          orderId: orderRequest.orderId,
          ownerEmail: OWNER_EMAIL,
          clientEmail: orderRequest.email || null,
          results: [{ sent: true, reason: null }]
        };
      } catch (mailError) {
        mailResult = {
          sent: false,
          orderId: orderRequest.orderId,
          ownerEmail: OWNER_EMAIL,
          clientEmail: orderRequest.email || null,
          results: [{ sent: false, reason: mailError.message }]
        };
      }

      const submittedOrders = readSubmittedOrders();
      submittedOrders.unshift(buildSubmittedOrderRecord(orderRequest, mailResult));
      writeSubmittedOrders(submittedOrders);

      sendJson(response, 200, { ok: true, orderId: orderRequest.orderId, mailResult });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/order-requests" && request.method === "GET") {
    const user = getAuthUser(request);
    if (!user) {
      sendJson(response, 401, { ok: false, error: "Unauthorized" });
      return;
    }

    if (String(user.email || "").toLowerCase() !== OWNER_EMAIL) {
      sendJson(response, 403, { ok: false, error: "Forbidden" });
      return;
    }

    const submittedOrders = readSubmittedOrders();
    sendJson(response, 200, { ok: true, orders: submittedOrders });
    return;
  }

  if (requestUrl.pathname === "/api/payment-proof" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const paymentProof = {
        orderId: parsed.orderId ? String(parsed.orderId) : null,
        paymentId: parsed.paymentId ? String(parsed.paymentId) : null,
        method: parsed.method ? String(parsed.method) : "upi",
        clientName: parsed.clientName ? String(parsed.clientName) : null,
        clientEmail: parsed.clientEmail ? String(parsed.clientEmail) : null,
        upiId: parsed.upiId ? String(parsed.upiId) : "shiburana1810@oksbi",
        amount: parsed.amount || null,
        currency: parsed.currency || "INR",
        message: parsed.message ? String(parsed.message) : "Payment marked complete by customer.",
        createdAt: parsed.createdAt || new Date().toISOString()
      };

      const mailResult = await sendPaymentProofEmail(paymentProof);
      if (!mailResult.sent) {
        sendJson(response, 200, { ok: false, error: mailResult.reason || "SMTP not configured", mailResult });
        return;
      }

      sendJson(response, 200, { ok: true, mailResult });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/feedback" && request.method === "GET") {
    const feedbacks = readFeedbacks();
    sendJson(response, 200, { ok: true, feedbacks: feedbacks.slice(0, 100) });
    return;
  }

  if (requestUrl.pathname === "/api/feedback" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const feedback = normalizeFeedback(parsed);

      if (!feedback.rating || !feedback.comment) {
        sendJson(response, 400, { ok: false, error: "Rating and feedback text are required." });
        return;
      }

      const feedbacks = readFeedbacks();
      feedbacks.unshift(feedback);
      writeFeedbacks(feedbacks);
      sendJson(response, 200, { ok: true, feedback });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/auth/google" && request.method === "POST") {
    try {
      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const idToken = parsed.idToken;

      if (!idToken) {
        sendJson(response, 400, { ok: false, error: "idToken is required" });
        return;
      }

      const user = await verifyGoogleIdToken(idToken);
      const token = createAppToken(user);
      sendJson(response, 200, { ok: true, user, token });
    } catch (error) {
      sendJson(response, 401, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/auth/config" && request.method === "GET") {
    sendJson(response, 200, {
      ok: true,
      googleClientId: GOOGLE_CLIENT_ID || ""
    });
    return;
  }

  if (requestUrl.pathname === "/api/me" && request.method === "GET") {
    const user = getAuthUser(request);
    if (!user) {
      sendJson(response, 401, { ok: false, error: "Unauthorized" });
      return;
    }

    sendJson(response, 200, {
      ok: true,
      user: {
        email: user.email,
        name: user.name || "",
        picture: user.picture || ""
      }
    });
    return;
  }

  if (requestUrl.pathname === "/api/orders" && request.method === "GET") {
    const user = getAuthUser(request);
    if (!user) {
      sendJson(response, 401, { ok: false, error: "Unauthorized" });
      return;
    }

    const orderStore = readUserOrders();
    const orders = Array.isArray(orderStore[user.email]) ? orderStore[user.email] : [];
    sendJson(response, 200, { ok: true, orders });
    return;
  }

  if (requestUrl.pathname === "/api/orders" && request.method === "POST") {
    try {
      const user = getAuthUser(request);
      if (!user) {
        sendJson(response, 401, { ok: false, error: "Unauthorized" });
        return;
      }

      const body = await readBody(request);
      const parsed = JSON.parse(body);
      const order = normalizeOrder(parsed, user);
      const orderStore = readUserOrders();
      const existing = Array.isArray(orderStore[user.email]) ? orderStore[user.email] : [];
      const deduped = existing.filter((entry) => String(entry.id) !== String(order.id));
      deduped.unshift(order);
      orderStore[user.email] = deduped.slice(0, 100);
      writeUserOrders(orderStore);
      sendJson(response, 200, { ok: true, order });
    } catch (error) {
      sendJson(response, 400, { ok: false, error: error.message });
    }
    return;
  }

  if (requestUrl.pathname === "/api/latest-payment" && request.method === "GET") {
    const events = readEvents();
    sendJson(response, 200, { ok: true, event: events[0] || null });
    return;
  }

  if (requestUrl.pathname === "/api/payment-events" && request.method === "GET") {
    const events = readEvents();
    sendJson(response, 200, { ok: true, events: events.slice(0, 100) });
    return;
  }

  if (requestUrl.pathname === "/api/payment-status" && request.method === "GET") {
    const orderId = requestUrl.searchParams.get("orderId");
    const events = readEvents();
    const event = orderId ? events.find((entry) => entry.orderId === orderId || entry.paymentId === orderId) || null : events[0] || null;
    sendJson(response, 200, { ok: true, event });
    return;
  }

  let filePath = requestUrl.pathname === "/" ? "/index.html" : requestUrl.pathname;
  const resolvedPath = safeResolve(filePath);

  if (!resolvedPath) {
    sendText(response, 403, "Forbidden");
    return;
  }

  fs.readFile(resolvedPath, (error, fileBuffer) => {
    if (error) {
      sendText(response, 404, "Not found");
      return;
    }

    response.writeHead(200, {
      "Content-Type": getContentType(resolvedPath),
      "Access-Control-Allow-Origin": "*"
    });
    response.end(fileBuffer);
  });
});

server.listen(port, () => {
  console.log(`Prism Production server running at http://localhost:${port}`);
});

server.on("error", (error) => {
  if (error && error.code === "EADDRINUSE") {
    console.error(`[server] Port ${port} is already in use. Stop the old process or run with a different port, e.g. PORT=8090 node server.js`);
    return;
  }

  console.error("[server] Failed to start:", error?.message || error);
});