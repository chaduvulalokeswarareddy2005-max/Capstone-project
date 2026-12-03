"use strict";

const http = require("node:http");
const nodemailer = require("nodemailer");

const PORT = Number(process.env.MAILER_PORT || 8090);
const HOST = process.env.SMTP_HOST || "smtp.gmail.com";
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_SECURE = process.env.SMTP_SECURE === "true" || SMTP_PORT === 465;
const SMTP_USER = (process.env.SMTP_USER || "").trim();
const SMTP_PASS = (process.env.SMTP_PASS || "").replace(/\s+/g, "");
const SMTP_FROM = (process.env.SMTP_FROM || SMTP_USER).trim();
const SHARED_TOKEN = (process.env.MAILER_SHARED_TOKEN || "").trim();

function isConfigured() {
  return Boolean(HOST && SMTP_USER && SMTP_PASS && SMTP_FROM);
}

function createTransport() {
  return nodemailer.createTransport({
    host: HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS,
    },
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > 64 * 1024) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch (err) {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    return sendJson(res, 200, {
      status: "UP",
      service: "idsf-mailer",
      configured: isConfigured(),
      host: HOST,
      port: SMTP_PORT,
    });
  }

  if (req.method === "POST" && req.url === "/send") {
    if (SHARED_TOKEN && req.headers["x-mailer-token"] !== SHARED_TOKEN) {
      return sendJson(res, 401, { ok: false, error: "Unauthorized mailer request" });
    }
    if (!isConfigured()) {
      return sendJson(res, 503, {
        ok: false,
        error: "SMTP_USER, SMTP_PASS, and SMTP_FROM must be set in .env to send emails via Nodemailer",
      });
    }
    try {
      const { to, subject, text, html } = await readJsonBody(req);
      if (!to || !subject || (!text && !html)) {
        return sendJson(res, 400, { ok: false, error: "Missing required fields: to, subject, text" });
      }
      const transporter = createTransport();
      const info = await transporter.sendMail({
        from: SMTP_FROM,
        to,
        subject,
        text: text || undefined,
        html: html || undefined,
      });
      console.log(`[mailer] Sent email via ${HOST}:${SMTP_PORT} to=${to} messageId=${info.messageId}`);
      return sendJson(res, 200, { ok: true, messageId: info.messageId });
    } catch (err) {
      console.error(`[mailer] Send failed:`, err.message);
      return sendJson(res, 502, { ok: false, error: err.message || "SMTP delivery failed" });
    }
  }

  return sendJson(res, 404, { ok: false, error: "Not found" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[mailer] Nodemailer service listening on :${PORT} (configured=${isConfigured()}, host=${HOST}:${SMTP_PORT})`);
});
